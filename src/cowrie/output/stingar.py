# Copyright (C) 2018 Alexander Merck <merckedsec@gmail.com>
# Copyright (C) 2026 Forewarned, Inc.
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

"""
Output plugin for the Stingar project using Fluentd.

Roughly based on the hpfeeds message format. Cowrie aggregates session
events in memory and emits one message to a local Fluent Bit / Fluentd
forwarder when the session closes.

Enrichment-enabled build (for the central stingar-engine):

* Emits on the standard ``events.cowrie`` tag family (full fluent tag
  ``stingar.events.cowrie``); central Fluentd routes that tag through the enrich
  pipeline (ES + the object-writer-sink). There is no separate ``enrichable``
  tag any more — this sensor's events ARE the enrichable events.
* On session close, inlines each successfully-captured file's bytes (both
  downloads fetched from a C2 and SFTP/SCP uploads pushed by the attacker) into
  ``hp_data.files[].content_b64`` (base64), capped at ``inline_max_bytes``.
  The central engine has no disk access — bytes must ride the wire. It hashes,
  sniffs, and ``strings``-scans them, then strips ``content_b64`` before the
  session lands in Elasticsearch. Files over the cap are shipped hash-only
  (the engine degrades to a valid metadata sighting). Both scripts and
  binaries are inlined; persistence of script text vs. binary metadata is the
  engine's decision, not the sensor's.
* Carries ``hp_data.files[].resolved_ip`` (attack-time DNS, from the in-session
  URL fetcher below) so domain-named C2s can be geolocated on the truth the
  attacker hit, not a later re-resolution.

In-session URL fetcher (folded into this plugin)
------------------------------------------------

For every command an attacker types (``cowrie.command.input``) this plugin
extracts URLs — including ones hidden inside ``nohup $SHELL -c "..."``,
``bash -c``, ``eval``, ``echo "..." | sh`` and ``base64 -d <<< "..." | sh``
wrappers — then fetches each URL using Cowrie's own network identity and writes
the bytes into Cowrie's downloads directory keyed by SHA256.

Cowrie's built-in ``curl``/``wget``/``tftp``/``ftpget``/``scp`` emulators
already handle this when the parser dispatches successfully; the fetcher fills
the gap for wrapper-hidden URLs and for tools Cowrie doesn't emulate (e.g.
``aria2c``, custom loaders). The bytes land in the same downloads dir so the
session-aggregation half of this plugin inlines them identically. Rather than
mutate session state from the fetch worker thread, a fetch emits a synthetic
``cowrie.session.file_download`` back through Cowrie's log bus (carrying the
attack-time ``resolved_ip``); that event is delivered on the reactor thread to
every output plugin — including this one's ``write()`` — so all ``self.meta``
mutation stays single-threaded.

Why in-session and not after-the-fact:

* The fetch goes out from Cowrie's own network identity — the C2 sees the same
  victim IP the attacker targeted, not a different scanner IP.
* The fetch happens at attack time, so we capture content the attacker would
  have received (C2s often rotate / serve decoys later).

Hard-coded safety guards on the fetcher:

* Scheme allowlist: ``http``/``https``/``ftp``/``tftp`` only.
* SSRF / private-network skip: RFC 1918, RFC 5737, loopback, link-local,
  multicast, IMDS — never fetch from these.
* Redirects followed but RE-VALIDATED per hop: the SSRF guard runs on every
  ``Location`` target, capped at a few hops. An attacker controls the C2
  response, so an unvalidated redirect would be a direct SSRF primitive
  (e.g. ``302 -> http://169.254.169.254/`` to reach instance metadata).
* TLS verification off (attacker C2s use self-signed certs); bytes are treated
  as an opaque blob, never executed.
* Size cap (``fetch_max_bytes``), 5 s connect / configurable read timeout.
* Per-URL in-process cache so a hot C2 only gets one fetch per process lifetime.
* Fetches run on a worker thread (``reactor.callInThread``) so the Cowrie
  session loop is not blocked while the fetch is in flight.

Config (all under ``[output_stingar]`` in ``cowrie.cfg``)::

    # session emit / byte inlining
    inline_download_bytes = true
    inline_max_bytes      = 5242880
    # in-session URL fetcher
    fetch_urls            = true
    fetch_download_path   = ${honeypot:download_path}   # use Cowrie's normal dir
    fetch_timeout_s       = 10
    fetch_max_bytes       = 52428800
    fetch_user_agent      = Wget/1.21.2
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import logging
import os
import re
import socket
import ssl
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from fluent import sender

from twisted.internet import reactor
from twisted.python import log as twisted_log

import cowrie.core.output
from cowrie.core.config import CowrieConfig

logger = logging.getLogger("cowrie.output.stingar")

# Emit on the standard events tag (full fluent tag: stingar.events.cowrie). The
# central Fluentd's stingar.events.* pipeline routes it to ES + the object sink;
# we no longer emit the separate stingar.enrichable tag.
COWRIE_TOPIC = "events.cowrie"

# Wire cap for inlined download bytes. Distinct from the engine's ES-side
# content cap (≤256 KB, scripts only): the sensor ships, the engine decides
# what to persist. 5 MB covers ~all real honeypot payloads (Mirai ELFs ~130 KB,
# scripts tiny); larger files ship hash-only.
CONTENT_INLINE_MAX = 5 * 1024 * 1024


# ---------------------------------------------------------------------------
# URL extraction + wrapper unwrapping
# ---------------------------------------------------------------------------

_RE_URL = re.compile(r"\b(?:https?|ftp|tftp)://[^\s\"'`<>|]+", re.IGNORECASE)

# Cowrie has native command emulators for these downloaders. When the attacker
# types one of them directly, Cowrie fetches the bytes itself and emits
# cowrie.session.file_download — we must NOT fetch again or the payload index
# gets duplicate entries. The fetcher only kicks in when the URL is hidden
# inside a wrapper Cowrie's parser can't unfurl (bash -c "...", echo "..."|sh,
# base64 -d <<<..., eval ..., or a command name Cowrie doesn't emulate).
_NATIVE_DOWNLOADER_BASENAMES = frozenset(
    {"wget", "curl", "tftp", "ftpget", "scp"}
)

# Split on shell separators so `cd /tmp && wget X; rm Y` is analyzed
# segment-by-segment — each side of `&&`/`||`/`;`/`|` is one dispatch.
_SHELL_SEPARATORS_RE = re.compile(r"&&|\|\||[;&|\n]+")


def _segment_dispatches_to_native(segment: str) -> bool:
    """True if Cowrie's parser will dispatch ``segment`` to a downloader.

    Only the segment's first token matters: ``nohup wget X`` dispatches
    to ``nohup`` (a no-op), not to ``wget``, so its URL is in our gap;
    ``wget X`` and ``/usr/bin/wget X`` both dispatch to ``wget`` and we
    leave them to native.
    """
    tokens = segment.strip().split()
    if not tokens:
        return False
    basename = tokens[0].rsplit("/", 1)[-1]
    return basename in _NATIVE_DOWNLOADER_BASENAMES


# Wrapper patterns: each captures the inner shell text we should re-scan.
_RE_BASE64_HERESTRING = re.compile(
    r"""base64\s+(?:-d|--decode)\s+<<<\s*["']?([A-Za-z0-9+/=]+)["']?""",
    re.IGNORECASE,
)
_RE_BASE64_ECHO_PIPE = re.compile(
    r"""echo\s+["']([A-Za-z0-9+/=]+)["']\s*\|\s*base64\s+(?:-d|--decode)""",
    re.IGNORECASE,
)
_RE_ECHO_PIPE_SH = re.compile(
    r"""echo\s+["'](.+?)["']\s*\|\s*(?:sh|bash|/bin/sh|/bin/bash)\b""",
    re.IGNORECASE | re.DOTALL,
)
_RE_EVAL_SUBSHELL = re.compile(
    r"""eval\s+["`$(]+(.+?)[`)"]+""", re.IGNORECASE | re.DOTALL
)
_RE_SHELL_DASH_C = re.compile(
    r"""(?:nohup\s+)?(?:bash|sh|\$SHELL|/bin/bash|/bin/sh)\s+-c\s+["'](.+?)["']""",
    re.IGNORECASE | re.DOTALL,
)

_MAX_UNWRAP_DEPTH = 4


def _try_b64_decode(blob: str) -> str | None:
    blob = blob.strip()
    pad = (-len(blob)) % 4
    try:
        raw = base64.b64decode(blob + ("=" * pad), validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def _unwrap_once(text: str) -> list[str]:
    """Return any payloads hidden inside ``text``. Empty list if nothing matched."""
    out: list[str] = []
    for pat in (_RE_BASE64_HERESTRING, _RE_BASE64_ECHO_PIPE):
        for m in pat.finditer(text):
            decoded = _try_b64_decode(m.group(1))
            if decoded:
                out.append(decoded)
    for m in _RE_ECHO_PIPE_SH.finditer(text):
        out.append(m.group(1))
    for m in _RE_EVAL_SUBSHELL.finditer(text):
        out.append(m.group(1))
    for m in _RE_SHELL_DASH_C.finditer(text):
        out.append(m.group(1))
    return out


def extract_urls(cmd: str) -> list[str]:
    """Pull every URL out of ``cmd`` and any wrapper-hidden inner payloads.

    The OUTER command is scanned segment-by-segment: segments that
    Cowrie's parser will dispatch to a native downloader (``wget``,
    ``curl``, etc.) are skipped — native captures those bytes and we
    must not double-fetch. UNWRAPPED inner shell texts are always
    scanned in full, because Cowrie's parser never saw them.
    """
    seen_text: set[str] = {cmd}
    queue = [cmd]
    inner_texts: list[str] = []
    depth = 0
    while queue and depth < _MAX_UNWRAP_DEPTH:
        depth += 1
        next_queue: list[str] = []
        for text in queue:
            for decoded in _unwrap_once(text):
                if decoded not in seen_text:
                    seen_text.add(decoded)
                    inner_texts.append(decoded)
                    next_queue.append(decoded)
        queue = next_queue

    urls: list[str] = []
    seen: set[str] = set()

    def _take(u: str) -> None:
        u = u.rstrip(").],};\"'>")
        if u and u not in seen:
            seen.add(u)
            urls.append(u)

    # Outer cmd: only segments that Cowrie's parser will NOT dispatch
    # to a native downloader. URLs in segments dispatched to native
    # downloaders are captured by Cowrie's wget/curl/… emulators.
    for segment in _SHELL_SEPARATORS_RE.split(cmd):
        if _segment_dispatches_to_native(segment):
            continue
        for u in _RE_URL.findall(segment):
            _take(u)

    # Unwrapped layers: Cowrie's parser never saw these. Extract URLs
    # from the full text — natives can't have captured them.
    for text in inner_texts:
        for u in _RE_URL.findall(text):
            _take(u)

    return urls


# ---------------------------------------------------------------------------
# SSRF guard
# ---------------------------------------------------------------------------

_SKIP_IPV4 = [
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
]
_SKIP_IPV6 = [
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
    ipaddress.IPv6Network("2001:db8::/32"),
    # IPv4-mapped (::ffff:0:0/96) and NAT64 (64:ff9b::/96) embed a v4 address
    # in a v6 one, so e.g. ::ffff:127.0.0.1 / 64:ff9b::7f00:1 reach loopback or
    # internal v4 space without matching any v4 rule above. Block the whole
    # embedding ranges. NOTE: only reachable if the resolver ever returns v6 —
    # _resolve() currently uses gethostbyname (v4 only), so today this only
    # bites on a v6 literal in the URL; keep these if _resolve moves to
    # getaddrinfo.
    ipaddress.IPv6Network("::ffff:0:0/96"),
    ipaddress.IPv6Network("64:ff9b::/96"),
]


def _ip_is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in _SKIP_IPV4)
    return any(addr in net for net in _SKIP_IPV6)


def _host_is_private(host: str) -> bool:
    return _ip_is_private(host)


def _resolve(host: str) -> str | None:
    """Resolve ``host`` to an IPv4 string (or pass an IP literal through).

    Blocking — only ever called from the fetch worker thread. Returns None
    on resolution failure.
    """
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def url_is_fetchable(url: str) -> bool:
    """Strict allowlist + SSRF check. Returns False for anything we won't fetch.

    This is the pre-resolution check (scheme + literal-host skip-list); a
    domain name still has to clear ``_fetchable_after_resolve`` once its A
    record is known.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme.lower() not in {"http", "https", "ftp", "tftp"}:
        return False
    host = parsed.hostname
    if not host:
        return False
    if _host_is_private(host):
        return False
    return True


def _fetchable_after_resolve(url: str) -> bool:
    """Full SSRF check for a fetch target, resolution included.

    Scheme allowlist + a resolvable host + neither the literal host nor its
    resolved address in the skip-lists. Used for the initial URL and re-run on
    every redirect hop. Blocking (DNS) — only call from the fetch worker thread.
    """
    if not url_is_fetchable(url):
        return False
    host = urlparse(url).hostname or ""
    ip = _resolve(host)
    return ip is not None and not _ip_is_private(ip)


# Honor the docstring's "capped at a few hops".
_MAX_REDIRECTS = 5


class _BlockedRedirect(urllib.error.URLError):
    """A redirect target failed the SSRF guard — abort the fetch entirely
    (don't fall back to returning the 3xx body)."""


class _GuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to targets that re-pass the SSRF guard.

    urllib's stock handler follows any ``Location`` automatically. Since an
    attacker controls the C2 response, that is a direct SSRF primitive — a
    ``302 -> http://169.254.169.254/`` would reach cloud metadata behind the
    guard that vetted only the original URL. We re-run the full guard
    (allowlist + resolve + private/link-local/metadata skip-list) on every hop
    and raise rather than follow a target that fails it.
    """

    max_redirections = _MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _fetchable_after_resolve(newurl):
            logger.info("stingar/urlfetch: blocking redirect to %s (guard)", newurl)
            raise _BlockedRedirect(f"redirect to {newurl} blocked by SSRF guard")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Output(cowrie.core.output.Output):
    """
    Output plugin for Stingar via Fluent forward protocol.

    Session aggregator + emitter (below) with the in-session URL fetcher folded
    in: ``write()`` both records session state and, on each command, kicks off
    guarded fetches of attacker-referenced URLs.
    """

    def __init__(self) -> None:
        self.identifier = CowrieConfig.get("output_stingar", "identifier")
        self.ip_addr = CowrieConfig.get("output_stingar", "ip_addr")
        self.hostname = CowrieConfig.get("output_stingar", "hostname")
        self.asn = CowrieConfig.get("output_stingar", "asn")
        self.tags = self.build_tags(CowrieConfig.get("output_stingar", "tags"))
        self.inline_bytes = CowrieConfig.getboolean(
            "output_stingar", "inline_download_bytes", fallback=True
        )
        self.inline_max = CowrieConfig.getint(
            "output_stingar", "inline_max_bytes", fallback=CONTENT_INLINE_MAX
        )

        # In-session URL fetcher config (folded in from the former
        # output_urlfetcher plugin; now all under [output_stingar]).
        self.fetch_urls = CowrieConfig.getboolean(
            "output_stingar", "fetch_urls", fallback=True
        )
        self.download_path = CowrieConfig.get(
            "output_stingar",
            "fetch_download_path",
            fallback=CowrieConfig.get(
                "honeypot", "download_path", fallback="var/lib/cowrie/downloads"
            ),
        )
        self.fetch_timeout_s = CowrieConfig.getint(
            "output_stingar", "fetch_timeout_s", fallback=10
        )
        self.fetch_max_bytes = CowrieConfig.getint(
            "output_stingar", "fetch_max_bytes", fallback=50 * 1024 * 1024
        )
        self.fetch_user_agent = CowrieConfig.get(
            "output_stingar", "fetch_user_agent", fallback="Wget/1.21.2"
        )
        # In-process URL cache so identical URLs across sessions only fetch once.
        self._fetched: set[str] = set()

        self.meta: dict[str, dict[str, Any]] = {}
        self.sender: sender.FluentSender | None = None
        super().__init__()

    @staticmethod
    def build_tags(tag_str: str) -> dict[str, Any]:
        tags: dict[str, Any] = {}
        for tag in tag_str.split(","):
            tag = tag.strip()
            if not tag:
                continue
            try:
                k, v = tag.split(":", 1)
                tags[k.strip()] = v.strip()
            except ValueError:
                tags.setdefault("misc", []).append(tag)
        return tags

    def start(self) -> None:
        host = CowrieConfig.get("output_stingar", "fluent_host")
        port = CowrieConfig.getint("output_stingar", "fluent_port")
        app = CowrieConfig.get("output_stingar", "app")
        self.sender = sender.FluentSender(app, host=host, port=port)
        if self.fetch_urls:
            os.makedirs(self.download_path, exist_ok=True)

    def stop(self) -> None:
        if self.sender is not None:
            self.sender.close()

    def write(self, entry: dict[str, Any]) -> None:
        session = entry.get("session")
        if session is None or session not in self.meta:
            if entry["eventid"] != "cowrie.session.connect":
                return

        eventid = entry["eventid"]

        if eventid == "cowrie.session.connect":
            self.meta[session] = {
                "app": "cowrie",
                "sensor": {
                    "uuid": self.identifier,
                    "hostname": self.hostname,
                    "tags": self.tags,
                    "asn": self.asn,
                },
                "protocol": entry["protocol"],
                "start_time": entry["timestamp"],
                "end_time": "",
                "src_ip": entry["src_ip"],
                "src_port": entry["src_port"],
                "dst_ip": self.ip_addr or entry["dst_ip"],
                "dst_port": entry["dst_port"],
                "hp_data": {
                    "con_type": "accept",
                    "transport": "tcp",
                    "session": session,
                    "credentials": [],
                    "commands": [],
                    "unknown_commands": [],
                    "urls": [],
                    "files": [],
                    "uploads": [],
                    "version": None,
                    "ttylog": None,
                    "arch": None,
                    "client_height": None,
                    "client_width": None,
                    "key_fingerprint": None,
                    "kex": None,
                },
            }

        elif eventid == "cowrie.login.success":
            u, p = entry["username"], entry["password"]
            self.meta[session]["hp_data"]["credentials"].append(
                {"username": u, "password": p, "success": True}
            )

        elif eventid == "cowrie.login.failed":
            u, p = entry["username"], entry["password"]
            self.meta[session]["hp_data"]["credentials"].append(
                {"username": u, "password": p, "success": False}
            )

        elif eventid == "cowrie.command.input":
            self.meta[session]["hp_data"]["commands"].append(entry["input"])
            # In-session URL fetcher: also scan this command for wrapper-hidden
            # or non-emulated URLs and fetch them off the reactor thread.
            if self.fetch_urls:
                self._maybe_fetch(entry, session)

        elif eventid == "cowrie.command.failed":
            self.meta[session]["hp_data"]["unknown_commands"].append(entry["input"])

        elif eventid in (
            "cowrie.session.file_download",
            "cowrie.session.file_download.failed",
            "cowrie.session.file_upload",
        ):
            action = "download" if "download" in eventid else "upload"
            status = "failed" if eventid.endswith(".failed") else "successful"
            url = entry.get("url", "")
            file_data = {
                "url": url,
                "outfile": entry.get("outfile", ""),
                "shasum": entry.get("shasum", ""),
                "action": action,
                "status": status,
                # Attack-time DNS resolution from the folded-in URL fetcher
                # (empty for native-emulated downloaders, which don't truly
                # connect).
                "resolved_ip": entry.get("resolved_ip", ""),
                # Attacker's chosen name for this instance (a masquerade IOC, e.g.
                # an upload named "sshd"). Cowrie's file_upload/download events carry
                # `filename` (basename); SCP also carries `destfile` (full path).
                "filename": entry.get("filename", ""),
                "destfile": entry.get("destfile", ""),
            }
            if url:
                self.meta[session]["hp_data"]["urls"].append(url)
            self.meta[session]["hp_data"]["files"].append(file_data)

        elif eventid == "cowrie.session.params":
            self.meta[session]["hp_data"]["arch"] = entry.get("arch")

        elif eventid == "cowrie.client.size":
            self.meta[session]["hp_data"]["client_width"] = entry.get("width")
            self.meta[session]["hp_data"]["client_height"] = entry.get("height")

        elif eventid == "cowrie.client.fingerprint":
            self.meta[session]["hp_data"]["key_fingerprint"] = entry.get("fingerprint")

        elif eventid == "cowrie.client.kex":
            self.meta[session]["hp_data"]["kex"] = {
                "hassh": entry.get("hassh"),
                "hassh_algorithms": entry.get("hasshAlgorithms"),
                "kex_algorithms": entry.get("kexAlgs"),
                "key_algorithms": entry.get("keyAlgs"),
                "enc_cs": entry.get("encCS"),
                "mac_cs": entry.get("macCS"),
                "comp_cs": entry.get("compCS"),
                "lang_cs": entry.get("langCS"),
            }

        elif eventid == "cowrie.client.version":
            self.meta[session]["hp_data"]["version"] = entry.get("version")

        elif eventid == "cowrie.log.closed":
            ttylog_path = entry.get("ttylog")
            if ttylog_path:
                with open(ttylog_path, "rb") as ttylog:
                    self.meta[session]["hp_data"]["ttylog"] = ttylog.read().hex()

        elif eventid == "cowrie.session.closed":
            meta = self.meta.pop(session, None)
            if meta is not None and self.sender is not None:
                meta["end_time"] = entry["timestamp"]
                if self.inline_bytes:
                    self._inline_file_bytes(meta["hp_data"])
                self.sender.emit(COWRIE_TOPIC, meta)

    def _inline_file_bytes(self, hp_data: dict[str, Any]) -> None:
        """Read each successfully-captured file off disk and inline it as base64.

        Covers both downloads (fetched from a C2) and SFTP/SCP uploads (pushed
        by the attacker) — Cowrie stores both in the downloads dir, and both are
        captured payloads the engine should analyse. Best-effort: a
        missing/oversized/unreadable file is skipped (no ``content_b64`` key),
        and the central engine degrades that file to a hash-only sighting. Never
        raises into the session-close path.
        """
        for f in hp_data.get("files", []):
            if f.get("action") not in ("download", "upload") or f.get("status") != "successful":
                continue
            path = f.get("outfile")
            if not path:
                continue
            try:
                if os.path.getsize(path) > self.inline_max:
                    continue
                with open(path, "rb") as fh:
                    f["content_b64"] = base64.b64encode(fh.read()).decode("ascii")
            except OSError as exc:
                logger.info("stingar: could not inline %s: %s", path, exc)

    # -----------------------------------------------------------------------
    # In-session URL fetcher (folded in from the former output_urlfetcher)
    # -----------------------------------------------------------------------

    def _maybe_fetch(self, entry: dict[str, Any], session_id: str) -> None:
        """Extract fetchable URLs from a command and fetch each off-thread."""
        cmd = entry.get("input", "")
        if not cmd:
            return
        for url in extract_urls(cmd):
            if url in self._fetched:
                continue
            self._fetched.add(url)
            if not url_is_fetchable(url):
                logger.info("stingar/urlfetch: skipping %s (guard)", url)
                continue
            # Fetch off the reactor thread so a slow C2 doesn't stall the
            # attacker's session UX.
            reactor.callInThread(self._fetch_and_store, url, session_id)

    def _fetch_and_store(self, url: str, session_id: str) -> None:
        """Synchronous fetch + write. Called on a worker thread."""
        # Resolve the host to the address actually contacted at attack time.
        # Re-check the resolved address against the SSRF skip-list to defend
        # against a DNS name that points into private space.
        host = urlparse(url).hostname or ""
        resolved_ip = _resolve(host)
        if resolved_ip and _ip_is_private(resolved_ip):
            logger.info("stingar/urlfetch: skipping %s (resolves to private %s)", url, resolved_ip)
            return

        try:
            content = self._do_get(url)
        except Exception as exc:
            logger.info("stingar/urlfetch: failed to GET %s: %s", url, exc)
            return
        if not content:
            return
        sha = hashlib.sha256(content).hexdigest()
        target = os.path.join(self.download_path, sha)
        new_file = not os.path.exists(target)
        if new_file:
            tmp = target + ".tmp"
            try:
                with open(tmp, "wb") as f:
                    f.write(content)
                os.rename(tmp, target)
            except OSError as exc:
                logger.warning("stingar/urlfetch: write failed for %s: %s", target, exc)
                return
            logger.info(
                "stingar/urlfetch: %s -> %s (%d bytes)", url, sha[:12], len(content)
            )
        else:
            logger.info(
                "stingar/urlfetch: %s already cached as %s", url, sha[:12]
            )

        # Emit cowrie.session.file_download from the reactor thread so this
        # plugin's own write() (and any other output plugin listening for
        # file_download) sees the URL as a captured file in hp_data.files[].
        # Keeping the round-trip on the log bus means all self.meta mutation
        # stays on the reactor thread.
        if session_id:
            reactor.callFromThread(
                self._emit_file_download,
                session_id, url, target, sha, len(content), resolved_ip or "",
            )

    def _emit_file_download(
        self,
        session_id: str,
        url: str,
        outfile: str,
        sha: str,
        size: int,
        resolved_ip: str,
    ) -> None:
        twisted_log.msg(
            eventid="cowrie.session.file_download",
            format="downloaded %(url)s -> %(outfile)s (sha=%(shasum)s)",
            session=session_id,
            url=url,
            outfile=outfile,
            shasum=sha,
            size=size,
            resolved_ip=resolved_ip,
        )

    def _do_get(self, url: str) -> bytes | None:
        """Blocking HTTP GET (called from a worker thread).

        Uses stdlib urllib so the plugin works against any Cowrie image
        without extra dependencies.
        """
        # Disable TLS verification — attacker C2s commonly use self-signed
        # certs. Bytes are stored as opaque blob; nothing is executed.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        # Build our own opener so redirects go through _GuardedRedirectHandler
        # (the stock urlopen auto-follows Location with no re-validation — an
        # SSRF hole). HTTPSHandler carries the no-verify context; HTTP and FTP
        # handlers come from build_opener's defaults.
        opener = urllib.request.build_opener(
            _GuardedRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )

        req = urllib.request.Request(
            url,
            headers={"User-Agent": self.fetch_user_agent, "Accept": "*/*"},
        )
        try:
            with opener.open(req, timeout=self.fetch_timeout_s) as r:
                # Cap by accumulated bytes; servers can lie about Content-Length.
                chunks: list[bytes] = []
                total = 0
                while total < self.fetch_max_bytes:
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
        except urllib.error.HTTPError as exc:
            if exc.code >= 400:
                return None
            raise
        return b"".join(chunks)[: self.fetch_max_bytes]
