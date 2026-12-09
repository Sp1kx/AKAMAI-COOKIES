

import argparse
import json
import math
import os
import re
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, urlparse

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

from akamai_requests_solver import AkamaiRequestsSolver  # noqa: E402
import integrity  # noqa: E402

DEFAULT_LANG = "es-ES,es;q=0.9,en;q=0.8"
DEFAULT_TIMEOUT = 25.0
DEFAULT_MAX_POSTS = 12
DEFAULT_ATTEMPTS = 2
FORWARD_TIMEOUT = 20.0

SESSION_TTL_SECONDS = 1800
MAX_SESSIONS = 64

ALLOWED_SCHEMES = ("http", "https", "socks4", "socks5", "socks5h")

RE_COLON_FORM = re.compile(
    r"^(?P<host>[^:/@]+):(?P<port>\d{1,5})(?::(?P<user>[^:]*):(?P<password>.*))?$"
)


class ProxyError(ValueError):
    """Raised when the supplied proxy string cannot be parsed."""


class MissingFieldError(ValueError):
    """Raised when a mandatory request field is absent."""

    def __init__(self, field: str, code: str, detail: str) -> None:
        super().__init__(detail)
        self.field = field
        self.code = code
        self.detail = detail


SESSION_PIN_RE = re.compile(r"[-_](session|sessid|sess|sticky|sid)[-_]", re.I)


def make_sticky_token() -> str:
    return uuid.uuid4().hex[:10]


def normalize_proxy(raw: Optional[str], sticky_token: Optional[str] = None) -> Tuple[str, str]:
    """
    Parse any supported proxy shape into a curl-usable URL.

    When sticky_token is given and the username is not already session-pinned,
    `-session-<token>` is appended so the provider keeps the SAME exit IP for
    every request of this solve. Akamai binds the /akam/<ver>/<hash> telemetry
    script to the IP that loaded the page; on a rotating pool the script fetch
    comes back 404 "Not Found" because the second request exits elsewhere.

    Returns (proxy_url, masked_proxy).
    Raises ProxyError on malformed input.
    """
    if raw is None:
        raise ProxyError("proxy is empty")

    text = str(raw).strip().strip('"').strip("'")
    if not text:
        raise ProxyError("proxy is empty")

    scheme = "http"

    if "://" in text:
        head, tail = text.split("://", 1)
        head = head.lower()
        if head not in ALLOWED_SCHEMES:
            raise ProxyError(f"unsupported proxy scheme '{head}' (allowed: {', '.join(ALLOWED_SCHEMES)})")
        scheme = head
        text = tail.strip()

    text = text.split("/", 1)[0].strip()
    if not text:
        raise ProxyError("proxy has no host:port")

    user: Optional[str] = None
    password: Optional[str] = None
    host: str
    port: str

    if "@" in text:
        creds, _, hostport = text.rpartition("@")
        if ":" in creds:
            user, password = creds.split(":", 1)
        else:
            user, password = creds, ""
        if ":" not in hostport:
            raise ProxyError("proxy host part is missing :port")
        host, port = hostport.rsplit(":", 1)
    else:
        m = RE_COLON_FORM.match(text)
        if not m:
            parts = text.split(":")
            raise ProxyError(
                "malformed proxy: expected 'host:port:user:pass' "
                f"(got {len(parts)} colon-separated part{'s' if len(parts) != 1 else ''})"
            )
        host = m.group("host")
        port = m.group("port")
        user = m.group("user")
        password = m.group("password")
        if user is not None and password is None:
            password = ""

    host = host.strip()
    if not host:
        raise ProxyError("proxy host is empty")

    try:
        port_i = int(port)
    except (TypeError, ValueError):
        raise ProxyError(f"proxy port '{port}' is not a number")
    if not (1 <= port_i <= 65535):
        raise ProxyError(f"proxy port {port_i} out of range 1-65535")

    auth = ""
    masked_auth = ""
    if user:
        pinned_user = user
        if sticky_token and not SESSION_PIN_RE.search(user):
            pinned_user = f"{user}-session-{sticky_token}"
        auth = f"{quote(pinned_user, safe='')}:{quote(password or '', safe='')}@"
        masked_auth = f"{pinned_user}:********@"

    proxy_url = f"{scheme}://{auth}{host}:{port_i}"
    masked = f"{scheme}://{masked_auth}{host}:{port_i}"
    return proxy_url, masked


RRE_CONTENT_DISPOSITION_NAME = re.compile(r'name="([^"]*)"')


def _parse_urlencoded(body: bytes) -> Dict[str, Any]:
    """application/x-www-form-urlencoded parser (no third-party deps)."""
    try:
        text = body.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return {}
    out: Dict[str, Any] = {}
    for key, vals in parse_qs(text, keep_blank_values=True).items():
        out[key] = vals[-1] if vals else ""
    return out


def _parse_multipart(body: bytes, boundary: str) -> Dict[str, Any]:
    """
    Minimal multipart/form-data parser (no third-party deps).
    Handles plain key/value fields; file parts are stored as their text content.
    """
    out: Dict[str, Any] = {}
    if not body:
        return out

    delim = b"--" + boundary.encode("utf-8", errors="replace") if boundary else b""

    if not delim or delim not in body:
        first = body.split(b"\r\n", 1)[0].strip()
        if first.startswith(b"--") and len(first) > 4:
            delim = first
        else:
            return out

    for chunk in body.split(delim):
        chunk = chunk.strip(b"\r\n")
        if not chunk or chunk == b"--":
            continue
        head, sep, part = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        head_text = head.decode("utf-8", errors="replace")
        m = RE_CONTENT_DISPOSITION_NAME.search(head_text)
        if not m:
            continue
        name = m.group(1)
        value = part.rstrip(b"\r\n")
        if "filename=" in head_text:
            try:
                out[name] = value.decode("utf-8", errors="replace")
            except Exception:
                out[name] = value
        else:
            out[name] = value.decode("utf-8", errors="replace")
    return out


async def _read_form(req: Request, ctype: str) -> Dict[str, Any]:
    """Parse any form body without requiring python-multipart."""
    body = await req.body()
    if not body:
        return {}

    lower_ct = ctype.lower()

    if "multipart/form-data" in lower_ct:
        try:
            form = await req.form()
            parsed = {k: v for k, v in form.items()}
            if parsed:
                return parsed
        except Exception:  
            pass
        boundary = ""
        for piece in ctype.split(";"):
            piece = piece.strip()
            if piece.lower().startswith("boundary="):
                boundary = piece.split("=", 1)[1].strip().strip('"')
                break
        return _parse_multipart(body, boundary)

    return _parse_urlencoded(body)


async def extract_payload(req: Request) -> Dict[str, Any]:
    data: Dict[str, Any] = {}

    raw_ctype = req.headers.get("content-type") or ""
    ctype = raw_ctype.lower()

    if "application/json" in ctype:
        try:
            body = await req.json()
            if isinstance(body, dict):
                data.update(body)
        except Exception:  
            pass
    elif "multipart/form-data" in ctype or "application/x-www-form-urlencoded" in ctype:
        try:
            data.update(await _read_form(req, raw_ctype))
        except Exception:  
            pass
    else:
        raw = await req.body()
        parsed_any = False
        if raw:
            try:
                import json as _json

                obj = _json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(obj, dict):
                    data.update(obj)
                    parsed_any = True
            except Exception:  
                parsed_any = False
        if not parsed_any and raw:
            try:
                data.update(
                    await _read_form(req, raw_ctype or "application/x-www-form-urlencoded")
                )
            except Exception:  
                pass

    qp: Dict[str, Any] = {k: v[-1] for k, v in parse_qs(req.url.query).items() if v}
    for k, v in qp.items():
        data.setdefault(k, v)

    hdr_proxy = req.headers.get("x-proxy") or req.headers.get("x-proxy-url")
    if hdr_proxy:
        data.setdefault("proxy", hdr_proxy)
    hdr_url = req.headers.get("x-url") or req.headers.get("x-target-url")
    if hdr_url:
        data.setdefault("url", hdr_url)

    return data


def _pick(data: Dict[str, Any], *names: str) -> Any:
    for n in names:
        if n in data and data[n] not in (None, ""):
            return data[n]
    return None


def _as_float(val: Any, default: float, lo: float, hi: float) -> float:
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, f))


def _as_int(val: Any, default: int, lo: int, hi: int) -> int:
    try:
        i = int(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, i))


def _check_number(value: Any, field: str, integer: bool = False) -> None:
    """Reject non-numeric / non-finite scalars before the clampers swallow them."""
    if value is None or value == "":
        return
    if isinstance(value, bool):
        raise InjectionError("bad_number", f"field '{field}' must be a number")
    try:
        f = float(value)
    except (TypeError, ValueError):
        raise InjectionError("bad_number", f"field '{field}' must be a number")
    if not math.isfinite(f):
        raise InjectionError("bad_number", f"field '{field}' must be finite")
    if integer and int(f) != f:
        raise InjectionError("bad_number", f"field '{field}' must be an integer")


MAX_BODY_BYTES = 64 * 1024
MAX_URL_LEN = 2048
MAX_UA_LEN = 512
MAX_LANG_LEN = 128
MAX_FIELD_LEN = 4096
MAX_HEADER_COUNT = 50
MAX_HEADER_VALUE_LEN = 8192


SOLVE_ALLOWED_KEYS = frozenset({
    "url", "site_url", "target_url", "site",
    "proxy", "proxy_url", "proxies",
    "user_agent", "ua", "useragent",
    "entry_url", "entry",
    "oidc_entry_url", "oidc_url",
    "lang", "accept_language",
    "node_bin",
    "sticky", "sticky_session", "pin",
    "session_token", "sticky_token",
    "probe", "check_proxy", "probe_timeout",
    "timeout", "max_posts", "attempts", "retries", "max_tries", "verbose",
    "sec_ch_ua", "js_langs", "session_id", "telemetry_path",
    "send_client_hints", "browser_family",
})

FORWARD_ALLOWED_KEYS = frozenset({
    "url", "target_url", "method", "headers",
    "data", "json_data", "json", "body",
    "proxy", "proxy_url",
    "session_id", "sid", "timeout", "user_agent", "ua",
})


FORWARD_HEADER_ALLOWLIST = frozenset({
    "accept", "accept-charset", "accept-encoding", "accept-language",
    "authorization", "cache-control", "content-type", "cookie", "dnt",
    "if-match", "if-modified-since", "if-none-match", "if-range",
    "if-unmodified-since", "origin", "pragma", "priority", "range", "referer",
    "sec-ch-prefers-color-scheme", "sec-ch-ua", "sec-ch-ua-bitness",
    "sec-ch-ua-full-version", "sec-ch-ua-full-version-list", "sec-ch-ua-mobile",
    "sec-ch-ua-model", "sec-ch-ua-platform", "sec-ch-ua-platform-version",
    "sec-ch-ua-wow64", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
    "sec-fetch-user", "sec-gpc", "upgrade", "upgrade-insecure-requests",
    "user-agent", "x-requested-with",
})

CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
PRINTABLE_RE = re.compile(r"^[\x20-\x7e]*$")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.\-]+$")

FORBIDDEN_HOST_SUFFIXES = (
    ".local", ".internal", ".localhost", ".lan", ".corp", ".intranet",
    "metadata.google.internal",
)
FORBIDDEN_HOST_EXACT = {"localhost", "metadata", "instance-data"}

ALLOW_LOCAL_NO_PROXY = os.environ.get("ALLOW_LOCAL_NO_PROXY", "1").strip().lower() not in ("0", "false", "no", "off")
RATE_LIMIT = int(os.environ.get("RATE_LIMIT", "120"))
RATE_WINDOW = float(os.environ.get("RATE_WINDOW", "60"))


class InjectionError(ValueError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def sanitize_text(
    value: Any,
    field: str,
    max_len: int = MAX_FIELD_LEN,
    printable_only: bool = True,
) -> Optional[str]:
    """
    Reject anything that is not a plain string, that carries control characters
    (CRLF header injection, NUL truncation) or that is oversized.
    """
    if value is None:
        return None
    if isinstance(value, (bool, int, float)):
        value = str(value)
    if not isinstance(value, str):
        raise InjectionError("bad_type", f"field '{field}' must be a string, got {type(value).__name__}")
    if CONTROL_CHARS_RE.search(value):
        raise InjectionError("control_chars", f"field '{field}' contains control characters — rejected")
    if printable_only and not PRINTABLE_RE.match(value):
        raise InjectionError("non_printable", f"field '{field}' contains non-printable characters — rejected")
    if len(value) > max_len:
        raise InjectionError("too_long", f"field '{field}' exceeds {max_len} characters")
    return value.strip() or None


def sanitize_headers(raw: Any) -> Dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise InjectionError("bad_type", "field 'headers' must be an object")
    if len(raw) > MAX_HEADER_COUNT:
        raise InjectionError("too_many_headers", f"'headers' exceeds {MAX_HEADER_COUNT} entries")
    out: Dict[str, str] = {}
    for k, v in raw.items():
        key = sanitize_text(k, "headers.key", 256)
        val = sanitize_text(v, "headers.value", MAX_HEADER_VALUE_LEN)
        if not key:
            continue
        if not HOSTNAME_RE.match(key.replace("-", "").replace("_", "")) and not re.match(r"^[A-Za-z0-9\-]+$", key):
            raise InjectionError("bad_header_name", f"header name '{key[:40]}' is not a valid token")
        low = key.lower()
        if low not in FORWARD_HEADER_ALLOWLIST:
            raise InjectionError("forbidden_header", f"header '{key}' is not on the forward allowlist")
        out[key] = val if val is not None else ""
    return out


def _is_blocked_host(host: str) -> bool:
    h = host.lower().strip(".")
    if h in FORBIDDEN_HOST_EXACT:
        return True
    if any(h.endswith(sfx) for sfx in FORBIDDEN_HOST_SUFFIXES):
        return True
    try:
        import ipaddress

        ip = ipaddress.ip_address(h)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        )
    except ValueError:
        return False


def validate_target_url(raw: Any, allow_private: bool) -> str:
    url = sanitize_text(raw, "url", MAX_URL_LEN)
    if not url:
        raise InjectionError("url_required", "target 'url' is required")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise InjectionError("invalid_url", f"scheme '{parsed.scheme or '(none)'}' not allowed (http/https only)")
    if parsed.username is not None or parsed.password is not None:
        raise InjectionError("invalid_url", "credentials inside the target url are not allowed")
    host = parsed.hostname or ""
    if not host:
        raise InjectionError("invalid_url", "target url has no host")
    if not HOSTNAME_RE.match(host):
        raise InjectionError("invalid_url", f"host '{host[:60]}' is not a valid hostname")
    if not allow_private and _is_blocked_host(host):
        raise InjectionError(
            "forbidden_target",
            f"'{host}' is a private/internal address — remote callers may only target public hosts",
        )
    return url



FORWARDED_HEADERS = (
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-server",
    "x-real-ip", "forwarded", "via",
    "cf-connecting-ip", "cf-ray", "cf-ipcountry", "cf-visitor", "cf-warp-tag-id",
    "true-client-ip", "x-original-forwarded-for", "x-client-ip", "x-cluster-client-ip",
    "fastly-client-ip", "x-azure-clientip", "x-amzn-trace-id", "x-amz-cf-id",
    "b3", "traceparent", "x-request-id", "x-correlation-id", "x-request-start",
)

LOOPBACK_PEERS = {"127.0.0.1", "::1", "localhost", "[::1]", "::ffff:127.0.0.1"}


def classify_origin(req: Request) -> Dict[str, Any]:
    """
    A Cloudflare tunnel / reverse proxy terminates on loopback, so the socket
    peer alone is not trustworthy. Any forwarding header means the request came
    from OUTSIDE, and then a proxy is mandatory.
    """
    peer = ((req.client.host if req.client else "") or "").strip()
    peer_norm = peer.replace("::ffff:", "")
    present = [h for h in FORWARDED_HEADERS if h in req.headers]

    if present:
        return {
            "is_local": False,
            "peer": peer_norm or "unknown",
            "forwarded_headers": present,
            "reason": (
                "forwarding header(s) present (" + ", ".join(present[:4]) +
                ") — request arrived through a CDN/tunnel/reverse proxy, not from this machine"
            ),
        }
    if peer_norm in LOOPBACK_PEERS:
        return {"is_local": True, "peer": peer_norm, "forwarded_headers": [],
                "reason": "direct loopback connection, no forwarding headers"}
    return {"is_local": False, "peer": peer_norm or "unknown", "forwarded_headers": [],
            "reason": f"non-loopback peer ({peer_norm or 'unknown'})"}


class RateLimiter:
    """Sliding-window limiter, applied to non-local callers only."""

    def __init__(self, limit: int = RATE_LIMIT, window: float = RATE_WINDOW) -> None:
        self.limit = limit
        self.window = window
        self._hits: Dict[str, List[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.time()
        with self._lock:
            bucket = [t for t in self._hits.get(key, ()) if now - t < self.window]
            if len(bucket) >= self.limit:
                self._hits[key] = bucket
                return False
            bucket.append(now)
            self._hits[key] = bucket
            if len(self._hits) > 4096:
                for k in list(self._hits):
                    if not self._hits[k]:
                        self._hits.pop(k, None)
            return True


LIMITER = RateLimiter()



_IMPERSONATE_CACHE: Optional[List[str]] = None


def _impersonate_targets() -> List[str]:
    global _IMPERSONATE_CACHE
    if _IMPERSONATE_CACHE is None:
        try:
            from curl_cffi.requests import BrowserType

            _IMPERSONATE_CACHE = [str(v).split(".")[-1] for v in BrowserType]
        except Exception:  # noqa: BLE001
            _IMPERSONATE_CACHE = []
    return _IMPERSONATE_CACHE


def _closest_target(prefix: str, major: int) -> Optional[str]:
    targets = _impersonate_targets()
    exact = f"{prefix}{major}"
    if exact in targets:
        return exact
    pool = sorted(
        int(t[len(prefix):]) for t in targets
        if t.startswith(prefix) and t[len(prefix):].isdigit()
    )
    if not pool:
        return None
    lower = [m for m in pool if m <= major]
    return f"{prefix}{(lower[-1] if lower else pool[0])}"


def resolve_browser_profile(ua: Optional[str]) -> Dict[str, Any]:
    """
    Pick the curl_cffi impersonate target + client-hint behaviour that MATCHES
    the declared User-Agent. A Firefox UA over a Chrome TLS fingerprint is an
    immediate Akamai rejection, so the two must never disagree.
    """
    profile: Dict[str, Any] = {
        "ua": None, "family": "chrome", "impersonate": None,
        "send_client_hints": True, "sec_ch_ua": None,
    }
    if not ua:
        return profile

    m = re.search(r"Firefox/(\d+)", ua)
    if m:
        profile.update(family="firefox", send_client_hints=False, sec_ch_ua=None,
                       impersonate=_closest_target("firefox", int(m.group(1))))
        return profile

    m = re.search(r"Edg(?:e|A|iOS)?/(\d+)", ua)
    if m:
        major = int(m.group(1))
        imp = _closest_target("chrome", major)
        ver = imp[len("chrome"):] if imp and imp.startswith("chrome") else str(major)
        profile.update(
            family="edge", send_client_hints=True, impersonate=imp,
            sec_ch_ua=f'"Not;A=Brand";v="8", "Chromium";v="{ver}", "Microsoft Edge";v="{ver}", '
                      f'"Google Chrome";v="{ver}"',
        )
        return profile

    m = re.search(r"Chrome/(\d+)", ua)
    if m:
        major = int(m.group(1))
        imp = _closest_target("chrome", major)
        ver = imp[len("chrome"):] if imp and imp.startswith("chrome") else str(major)
        profile.update(
            family="chrome", send_client_hints=True, impersonate=imp,
            sec_ch_ua=f'"Not;A=Brand";v="8", "Chromium";v="{ver}", "Google Chrome";v="{ver}"',
        )
        return profile

    m = re.search(r"Version/(\d+)[\d.]*\s+Safari", ua)
    if m:
        profile.update(family="safari", send_client_hints=False, sec_ch_ua=None,
                       impersonate=_closest_target("safari", int(m.group(1))))
        return profile

    if "Safari" in ua:
        profile.update(family="safari", send_client_hints=False, sec_ch_ua=None)
        return profile

    profile.update(family="unknown", send_client_hints=False, sec_ch_ua=None)
    return profile


def default_lang_for(url: str) -> str:
    host = (urlparse(url).netloc or "").lower()
    if "movistar" in host:
        return "es-ES,es;q=0.9,en;q=0.8"
    return "en-US,en;q=0.9"


class SessionStore:
    def __init__(self, ttl: int = SESSION_TTL_SECONDS, max_items: int = MAX_SESSIONS) -> None:
        self._items: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._ttl = ttl
        self._max = max_items

    def prune(self) -> None:
        now = time.time()
        with self._lock:
            expired = [k for k, v in self._items.items() if now - v["last_used"] > self._ttl]
            for k in expired:
                sess = self._items.pop(k, {}).get("session")
                _safe_close(sess)
            if len(self._items) > self._max:
                ordered = sorted(self._items.items(), key=lambda kv: kv[1]["last_used"])
                for k, v in ordered[: len(self._items) - self._max]:
                    self._items.pop(k, None)
                    _safe_close(v.get("session"))

    def put(self, session_id: str, session: Any, proxy_url: str, masked: str, url: str) -> None:
        self.prune()
        now = time.time()
        with self._lock:
            old = self._items.get(session_id)
            if old:
                _safe_close(old.get("session"))
            self._items[session_id] = {
                "session": session,
                "proxy_url": proxy_url,
                "proxy": masked,
                "url": url,
                "created": now,
                "last_used": now,
            }

    def get(self, session_id: str, proxy_url: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self._lock:
            item = self._items.get(session_id)
            if not item:
                return None
            if time.time() - item["last_used"] > self._ttl:
                self._items.pop(session_id, None)
                _safe_close(item.get("session"))
                return None
            if proxy_url and item["proxy_url"] != proxy_url:
                return None
            item["last_used"] = time.time()
            return item

    def list(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            return [
                {
                    "session_id": k,
                    "proxy": v["proxy"],
                    "url": v["url"],
                    "age_seconds": round(now - v["created"], 1),
                    "idle_seconds": round(now - v["last_used"], 1),
                }
                for k, v in self._items.items()
            ]

    def clear(self) -> int:
        with self._lock:
            n = len(self._items)
            for v in self._items.values():
                _safe_close(v.get("session"))
            self._items.clear()
            return n


def _safe_close(session: Any) -> None:
    try:
        if session is not None and hasattr(session, "close"):
            session.close()
    except Exception:
        pass


STORE = SessionStore()


PROXY_ERROR_MAP = (
    ("curl: (7)", "proxy_refused", "the proxy refused the connection — host:port unreachable"),
    ("curl: (97)", "proxy_unreachable", "the proxy could not be reached"),
    ("curl: (28)", "proxy_timeout", "the proxy timed out"),
    ("curl: (35)", "proxy_tls_reset", "TLS reset — typical of a rotating exit node changing IP mid-session"),
    ("curl: (52)", "proxy_empty_reply", "the proxy returned an empty reply"),
    ("curl: (55)", "proxy_send_failed", "failed sending data to the proxy"),
    ("curl: (56)", "proxy_reset", "the proxy reset the connection mid-transfer"),
    ("curl: (6)", "proxy_dns", "could not resolve the proxy hostname"),
    ("could not resolve host", "proxy_dns", "could not resolve the proxy hostname"),
    ("407", "proxy_auth", "the proxy rejected the credentials (HTTP 407)"),
    ("connection was reset", "proxy_reset", "connection reset by the proxy"),
    ("timed out", "proxy_timeout", "proxy timeout"),
)


def classify_proxy_error(msg: str) -> Tuple[str, str]:
    low = (msg or "").lower()
    for token, code, hint in PROXY_ERROR_MAP:
        if token in low:
            return code, hint
    return "proxy_error", "the proxy failed for an unclassified reason"


def parse_proxy_list(raw: Any) -> List[str]:
    """Accept one proxy string, a JSON array, or a | / newline separated list."""
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        items = [str(x) for x in raw]
    elif isinstance(raw, str):
        items = re.split(r"[|\n\r]+", raw)
    else:
        return []
    out: List[str] = []
    for it in items:
        it = it.strip().strip(",").strip()
        if it and it not in out:
            out.append(it)
    return out[:8]


def probe_proxy(proxy_url: str, timeout: float = 8.0) -> Dict[str, Any]:
    """
    Cheap reachability probe: TCP connect, then one tiny request through the
    tunnel. A dead or mis-authenticated proxy fails here in about a second
    instead of burning a full page download plus the Node VM.
    """
    started = time.perf_counter()
    parsed = urlparse(proxy_url)
    host = parsed.hostname or ""
    port = parsed.port or 80
    result: Dict[str, Any] = {
        "tcp_ok": False, "tcp_ms": None, "exit_ip": None,
        "probe_status": None, "error_code": None, "error_detail": None,
        "proxy": _mask_proxy_url(proxy_url),
    }

    try:
        with socket.create_connection((host, port), timeout=min(timeout, 8.0)):
            result["tcp_ok"] = True
            result["tcp_ms"] = round((time.perf_counter() - started) * 1000, 1)
    except Exception as exc: 
        result["error_code"] = "proxy_unreachable"
        result["error_detail"] = f"TCP connect to {host}:{port} failed — {type(exc).__name__}: {exc}"
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
        return result

    sess = None
    try:
        from curl_cffi import requests as c_requests

        sess = c_requests.Session(impersonate="chrome120")
        sess.proxies = {"http": proxy_url, "https": proxy_url}
        r = sess.get("https://api.ipify.org?format=json", timeout=timeout,
                     headers={"Accept": "application/json", "User-Agent": "curl/8.4.0"})
        result["probe_status"] = r.status_code
        if r.status_code == 200:
            try:
                result["exit_ip"] = (r.json() or {}).get("ip")
            except Exception:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", r.text or "")
                result["exit_ip"] = m.group(1) if m else None
        elif r.status_code == 407:
            result["error_code"] = "proxy_auth"
            result["error_detail"] = "the proxy rejected the credentials (HTTP 407)"
        else:
            result["error_code"], result["error_detail"] = classify_proxy_error(f"HTTP {r.status_code}")
    except Exception as exc: 
        code, hint = classify_proxy_error(f"{type(exc).__name__}: {exc}")
        result["error_code"] = code
        result["error_detail"] = f"{hint} ({type(exc).__name__})"
    finally:
        _safe_close(sess)

    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return result


def _mask_proxy_url(proxy_url: str) -> str:
    """http://user:pass@host:port -> http://user:********@host:port"""
    try:
        p = urlparse(proxy_url)
        if not p.username:
            return proxy_url
        auth = f"{p.username}:********@"
        return f"{p.scheme}://{auth}{p.hostname}:{p.port}"
    except Exception:
        return "(proxy)"


def _blocking_solve(
    url: str,
    proxy_plans: List[Dict[str, Any]],
    entry_url: Optional[str],
    oidc_entry_url: Optional[str],
    lang: str,
    js_langs: List[str],
    timeout: float,
    max_posts: int,
    attempts: int,
    node_bin: str,
    verbose: bool,
    ua: Optional[str] = None,
    impersonate: Optional[str] = None,
    sec_ch_ua: Optional[str] = None,
    send_client_hints: bool = True,
    max_total_tries: int = 6,
) -> Dict[str, Any]:

    plans: List[Dict[str, Any]] = proxy_plans or [
        {"url": None, "masked": "(direct: no proxy)", "token": None}
    ]

    last_err: Optional[str] = None
    solver: Optional[AkamaiRequestsSolver] = None
    ok = False
    abck = ""
    cookies: Dict[str, str] = {}
    timings: List[Dict[str, Any]] = []
    proxy_errors: List[Dict[str, Any]] = []
    winning: Dict[str, Any] = plans[0]
    used_attempts = 0
    success = False

    plan_idx = 0
    while plan_idx < len(plans) and used_attempts < max_total_tries and not success:
        plan = plans[plan_idx]

        base_kwargs: Dict[str, Any] = dict(
            proxy=plan["url"],
            node_bin=node_bin,
            accept_language=lang,
            js_langs=js_langs,
            verbose=verbose,
            send_client_hints=send_client_hints,
        )
        if ua:
            base_kwargs["ua"] = ua
        if impersonate:
            base_kwargs["impersonate"] = impersonate
        if sec_ch_ua:
            base_kwargs["sec_ch_ua"] = sec_ch_ua

        rotate = False
        repin = False
        for _ in range(attempts):
            if used_attempts >= max_total_tries:
                break
            used_attempts += 1
            t0 = time.perf_counter()
            try:
                solver = AkamaiRequestsSolver(**base_kwargs)
                ok, abck, cookies = solver.solve_session(
                    target_url=url,
                    entry_url=entry_url,
                    timeout=timeout,
                    max_posts=max_posts,
                )
                elapsed = round((time.perf_counter() - t0) * 1000, 1)
                if ok and "~0~" in (abck or ""):
                    timings.append({"proxy": plan["masked"], "ms": elapsed, "result": "validated"})
                    winning = plan
                    success = True
                    break
                last_err = "abck not validated (no ~0~ token)"
                timings.append({"proxy": plan["masked"], "ms": elapsed, "result": "not_validated"})
                if getattr(solver, "sensor_rejected", False) and plan["url"]:
                    last_err = (
                        "sensor accepted (HTTP 201) but _abck stayed ~-1~ — this exit IP is "
                        "being rejected for the target"
                    )
                    timings[-1]["result"] = "sensor_rejected"
                    new_token = make_sticky_token()
                    new_url = re.sub(r"-session-[A-Za-z0-9]+", f"-session-{new_token}", plan["url"])
                    new_masked = re.sub(r"-session-[A-Za-z0-9]+", f"-session-{new_token}", plan["masked"])
                    if new_url != plan["url"]:
                        plan = {"url": new_url, "masked": new_masked, "token": new_token}
                        plans[plan_idx] = plan
                        base_kwargs["proxy"] = new_url
                        repin = True
                    else:
                        rotate = True
                    break
            except Exception as exc: 
                elapsed = round((time.perf_counter() - t0) * 1000, 1)
                msg = f"{type(exc).__name__}: {exc}"
                last_err = msg
                code, hint = classify_proxy_error(msg)
                timings.append({"proxy": plan["masked"], "ms": elapsed, "result": code})
                if plan["url"] and code.startswith("proxy"):
                    proxy_errors.append({"proxy": plan["masked"], "code": code, "hint": hint})
                    rotate = True
                    break
            ok = False

        if success:
            break
        if repin:
            pass
        elif rotate:
            plan_idx += 1
        elif plan_idx + 1 < len(plans) and used_attempts >= max_total_tries:
            break
        else:
            plan_idx += 1

    if solver is None:
        return {
            "ok": False, "error": last_err or "solver failed to initialize",
            "abck": "", "cookies": {}, "attempts": used_attempts, "tries": len(timings),
            "session": None,
            "timings": timings, "proxy_errors": proxy_errors, "winning": winning,
        }

    sid, sdata = "", ""
    if oidc_entry_url:
        try:
            r_oidc = solver.session.get(
                oidc_entry_url,
                allow_redirects=False,
                timeout=15,
                headers={
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": lang,
                },
            )
            loc = r_oidc.headers.get("location", "") or ""
            if "sessionID=" in loc:
                qs = parse_qs(urlparse(loc).query or (loc.split("?", 1)[1] if "?" in loc else loc))
                sid = (qs.get("sessionID") or [""])[0]
                sdata = (qs.get("sessionData") or [""])[0]
        except Exception as exc: 
            last_err = (last_err + " | " if last_err else "") + f"oidc: {type(exc).__name__}"

    try:
        fingerprint = solver.generate_xor85_fingerprint()
    except Exception:  
        fingerprint = ""

    return {
        "ok": bool(ok and "~0~" in (abck or "")),
        "error": None if (ok and "~0~" in (abck or "")) else last_err,
        "abck": abck,
        "cookies": cookies,
        "attempts": used_attempts,
        "tries": len(timings),
        "session": solver.session,
        "fingerprint": fingerprint,
        "sessionID": sid,
        "sessionData": sdata,
        "timings": timings,
        "proxy_errors": proxy_errors,
        "winning": winning,
    }


def _error_response(status: int, code: str, detail: str, **extra: Any) -> JSONResponse:
    payload = {"status": "error", "error": code, "detail": detail}
    payload.update(extra)
    return JSONResponse(status_code=status, content=payload)



AUDIT_PATH = os.path.join(CURRENT_DIR, "audit.log")
AUDIT_MAX_BYTES = 5 * 1024 * 1024
_AUDIT_LOCK = threading.Lock()


def _url_for_audit(raw: Any) -> Optional[str]:
    """Truncate to scheme+host+path — the query string can carry secrets."""
    if not raw:
        return None
    try:
        p = urlparse(str(raw))
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}{p.path}"[:300]
    except Exception: 
        pass
    return str(raw)[:200]


def _audit(
    peer: str,
    is_local: bool,
    method: str,
    path: str,
    verdict: str,
    code: Optional[str] = None,
    url: Any = None,
    proxy_masked: Optional[str] = None,
    tampered: Optional[bool] = None,
) -> None:
    try:
        entry: Dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "peer": peer,
            "is_local": bool(is_local),
            "method": method,
            "path": path,
            "verdict": verdict,
        }
        if code:
            entry["code"] = code
        url_host = _url_for_audit(url)
        if url_host:
            entry["url_host"] = url_host
        if proxy_masked:
            entry["proxy_masked"] = proxy_masked
        if tampered is not None:
            entry["tampered"] = bool(tampered)
        line = json.dumps(entry, separators=(",", ":")) + "\n"
        with _AUDIT_LOCK:
            try:
                if os.path.getsize(AUDIT_PATH) > AUDIT_MAX_BYTES:
                    os.replace(AUDIT_PATH, AUDIT_PATH + ".1")
            except OSError:
                pass
            with open(AUDIT_PATH, "a", encoding="utf-8") as f:
                f.write(line)
    except Exception: 
        pass


app = FastAPI(
    title="Akamai Bot Manager v3 Solver Server (proxy-mandatory)",
    version="2.0.0",
    description="POST /solve with {url, proxy}. Proxy format host:port:user:pass. No proxy -> 400.",
)


TAMPERED = False
INTEGRITY_STATE: Dict[str, Any] = {}


def _integrity_startup() -> None:
    global TAMPERED, INTEGRITY_STATE
    key = integrity.load_key()
    state = integrity.verify(key)
    if state["missing_baseline"] and integrity.KEY_ORIGIN == "generated":
        integrity.build_baseline(key)
        state = integrity.verify(key)
        print(
            "[integrity] WARNING: first run - no baseline and no key existed, so the "
            "current sources were signed into integrity_baseline.json. Confirm the "
            "files are clean before trusting it.",
            file=sys.stderr, flush=True,
        )
    elif state["missing_baseline"]:
.
        state["reason"] = (
            "baseline missing although an integrity key already exists - it was "
            "deleted, which is how a source edit gets re-trusted silently"
        )
    INTEGRITY_STATE = state
    if state["ok"]:
        return

    lines = [
        "=" * 74,
        "CRITICAL: SOURCE INTEGRITY FAILURE",
        "=" * 74,
        f" reason   : {state.get('reason')}",
        f" tampered : {', '.join(state['tampered']) or '(none — baseline HMAC invalid)'}",
    ]
    for name in state["tampered"]:
        lines.append(f"   {name}")
        lines.append(f"     expected: {state['expected'].get(name)}")
        lines.append(f"     current : {state['current'].get(name)}")
    lines.append("=" * 74)
    print("\n".join(lines), file=sys.stderr, flush=True)

    if os.environ.get("ALLOW_TAMPERED_START", "").strip().lower() not in ("1", "true", "yes", "on"):
        print(
            "[integrity] refusing to serve from tampered code "
            "(env ALLOW_TAMPERED_START=1 overrides — not recommended)",
            file=sys.stderr, flush=True,
        )
        raise SystemExit(1)
    TAMPERED = True
    print(
        "[integrity] ALLOW_TAMPERED_START is set — starting anyway; "
        "/health and every /solve response will report the integrity failure",
        file=sys.stderr, flush=True,
    )


_integrity_startup()


@app.get("/health")
def health() -> Dict[str, Any]:
    try:
        integrity_ok = bool(integrity.verify(integrity.load_key())["ok"])
    except Exception:
        integrity_ok = False
    return {
        "status": "ok",
        "service": "Akamai v3 Requests Solver Server",
        "proxy_required": True,
        "proxy_policy": "mandatory, except for direct loopback callers with no forwarding headers",
        "proxy_format": "host:port:user:pass",
        "active_sessions": len(STORE.list()),
        "integrity_ok": integrity_ok,
    }


@app.get("/")
def root() -> Dict[str, Any]:
    return {
        "service": "Akamai v3 Solver Server (proxy-mandatory)",
        "endpoints": {
            "GET /health": "liveness probe",
            "POST /solve": "requires url + proxy (host:port:user:pass)",
            "POST /forward": "requires url + proxy, optional session_id",
            "GET /sessions": "list cached solved sessions",
            "DELETE /sessions": "clear cached sessions",
            "GET /integrity": "source tamper-detection status (hashes only, no key material)",
            "POST /integrity/baseline": "re-sign the integrity baseline (loopback only, X-Integrity-Confirm: yes)",
        },
        "proxy_policy": {
            "local_loopback": "proxy optional (only when the socket peer is 127.0.0.1/::1 AND no forwarding headers are present)",
            "cloudflare_tunnel_or_remote": "proxy MANDATORY — x-forwarded-for / cf-connecting-ip / cf-ray / via / x-request-id and similar headers prove the call came from outside",
            "disable_local_exemption": "set env ALLOW_LOCAL_NO_PROXY=0",
        },
        "proxy_formats": [
            "host:port:user:pass",
            "host:port",
            "user:pass@host:port",
            "http://user:pass@host:port",
            "socks5://user:pass@host:port",
        ],
        "solve_payload": {
            "url": "required - target site url",
            "proxy": "required - host:port:user:pass",
            "user_agent": "optional - TLS fingerprint is auto-aligned to it (firefox155 / chrome152 / safari184 ...)",
            "entry_url": "optional - warm-up navigation url",
            "oidc_entry_url": "optional - url to harvest sessionID/sessionData",
            "timeout": f"optional - default {DEFAULT_TIMEOUT}",
            "max_posts": f"optional - default {DEFAULT_MAX_POSTS}",
            "attempts": f"optional - default {DEFAULT_ATTEMPTS} (max 5)",
            "lang": "optional - defaults to en-US,en;q=0.9 (es-ES for movistar hosts)",
            "node_bin": "optional - node executable (default: node)",
        },
        "hardening": [
            "control characters / CRLF rejected in every field",
            "body capped at 64 KB, url at 2048 chars, user_agent at 512",
            "credentials inside the target url are rejected",
            "remote callers cannot target private/loopback/link-local hosts (SSRF guard)",
            "host / content-length / transfer-encoding / proxy-authorization headers cannot be overridden via /forward",
            "rate limit for non-local callers: RATE_LIMIT per RATE_WINDOW seconds",
            "proxy passwords never logged, stored or returned",
            "caller-supplied /forward headers must be on a strict browser-header allowlist",
            "unknown top-level parameters on /solve and /forward are rejected (400 unknown_parameter)",
            "source files are SHA-256 + HMAC verified at startup — tampered code refuses to boot",
            "append-only audit.log records every solve/forward/rebaseline/rejection",
        ],
    }


@app.get("/integrity")
def integrity_status() -> JSONResponse:
    try:
        state = integrity.verify(integrity.load_key())
    except Exception as exc: 
        state = {"ok": False, "missing_baseline": False, "mac_valid": False,
                 "tampered": [], "current": {}, "expected": {},
                 "reason": f"{type(exc).__name__}: {exc}"}
    return JSONResponse(status_code=200, content=state)


@app.post("/integrity/baseline")
async def integrity_rebaseline(req: Request):
    origin = classify_origin(req)
    is_local = bool(origin["is_local"])

    if not is_local:
        _audit(origin["peer"], is_local, "POST", "/integrity/baseline", "rejected",
               code="integrity_local_only", tampered=TAMPERED)
        return _error_response(
            403, "integrity_local_only",
            "re-signing the integrity baseline is only allowed from a direct loopback "
            "connection with no forwarding headers",
            origin_reason=origin["reason"],
        )

    if not LIMITER.allow(origin["peer"]):
        _audit(origin["peer"], is_local, "POST", "/integrity/baseline", "rejected",
               code="rate_limited", tampered=TAMPERED)
        return _error_response(429, "rate_limited", f"too many requests from {origin['peer']}")

    confirm = (req.headers.get("x-integrity-confirm") or "").strip().lower()
    if confirm != "yes":
        _audit(origin["peer"], is_local, "POST", "/integrity/baseline", "rejected",
               code="confirm_required", tampered=TAMPERED)
        return _error_response(
            400, "confirm_required",
            "re-signing overwrites the tamper-evidence root — send header "
            "'X-Integrity-Confirm: yes' to confirm you trust the current sources",
        )

    key = integrity.load_key()
    baseline = integrity.build_baseline(key)
    INTEGRITY_STATE.clear()
    INTEGRITY_STATE.update(integrity.verify(key))
    print(f"[INTEGRITY] baseline re-signed by peer {origin['peer']}: "
          + ", ".join(f"{n}={h}" for n, h in baseline["files"].items()), flush=True)
    _audit(origin["peer"], is_local, "POST", "/integrity/baseline", "granted", tampered=TAMPERED)
    return {
        "status": "ok",
        "generated_at": baseline["generated_at"],
        "files": baseline["files"],
        "mac": baseline["mac"],
    }


@app.post("/solve")
async def solve(req: Request):
    started = time.perf_counter()

    origin = classify_origin(req)
    is_local = bool(origin["is_local"])

    clen = req.headers.get("content-length") or ""
    if clen.isdigit() and int(clen) > MAX_BODY_BYTES:
        _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
               code="payload_too_large", tampered=TAMPERED)
        return _error_response(413, "payload_too_large", f"request body exceeds {MAX_BODY_BYTES} bytes")

    if not is_local and not LIMITER.allow(origin["peer"]):
        _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
               code="rate_limited", tampered=TAMPERED)
        return _error_response(429, "rate_limited",
                               f"too many requests from {origin['peer']}",
                               retry_after_seconds=int(RATE_WINDOW))

    try:
        data = await extract_payload(req)
    except Exception:  
        _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
               code="bad_request", tampered=TAMPERED)
        return _error_response(400, "bad_request", "unreadable request body")

    unknown = sorted(k for k in data if k not in SOLVE_ALLOWED_KEYS)
    if unknown:
        _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
               code="unknown_parameter", url=data.get("url"), tampered=TAMPERED)
        return _error_response(
            400, "unknown_parameter",
            f"unknown parameter(s): {', '.join(unknown[:10])}",
            unknown_parameters=unknown[:20], local_request=is_local,
        )

    try:
        raw_proxy = _pick(data, "proxy", "proxy_url", "proxies")
        if raw_proxy is not None:
            sanitize_text(raw_proxy, "proxy", MAX_FIELD_LEN)

        raw_url = _pick(data, "url", "site_url", "target_url", "site")
        url = validate_target_url(raw_url, allow_private=is_local)

        raw_ua = _pick(data, "user_agent", "ua", "useragent")
        ua_value = sanitize_text(raw_ua, "user_agent", MAX_UA_LEN) if raw_ua is not None else None

        entry_url = _pick(data, "entry_url", "entry")
        if entry_url:
            entry_url = validate_target_url(entry_url, allow_private=is_local)

        oidc_entry_url = _pick(data, "oidc_entry_url", "oidc_url")
        if oidc_entry_url:
            oidc_entry_url = validate_target_url(oidc_entry_url, allow_private=is_local)

        lang = sanitize_text(_pick(data, "lang", "accept_language"), "lang", MAX_LANG_LEN)
        if lang and not re.match(r"^[A-Za-z0-9,;=.\-\s]+$", lang):
            raise InjectionError("bad_charset", "field 'lang' contains disallowed characters")

        node_bin = sanitize_text(_pick(data, "node_bin"), "node_bin", 256) or "node"
        if not re.match(r"^[A-Za-z0-9._\-/\\: ]+$", node_bin):
            raise InjectionError("bad_charset", "field 'node_bin' contains disallowed characters")

        _check_number(_pick(data, "timeout"), "timeout")
        _check_number(_pick(data, "probe_timeout"), "probe_timeout")
        for _nf in ("max_posts", "max_tries", "attempts", "retries"):
            _check_number(_pick(data, _nf), _nf, integer=True)
    except InjectionError as exc:
        _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
               code=exc.code, url=data.get("url"), tampered=TAMPERED)
        return _error_response(400, exc.code, exc.detail, local_request=is_local)


    proxy_url: Optional[str]
    sticky_token: Optional[str] = None
    proxy_plans: List[Dict[str, Any]] = []
    proxy_probes: List[Dict[str, Any]] = []
    if raw_proxy is None or not str(raw_proxy).strip():
        if is_local and ALLOW_LOCAL_NO_PROXY:
            proxy_url, masked = None, "(direct: local loopback request)"
        else:
            _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
                   code="proxy_required", url=url, tampered=TAMPERED)
            return _error_response(
                400,
                "proxy_required",
                "a solve request without a proxy is not allowed. send 'proxy' as "
                "host:port:user:pass (JSON body, form field, ?proxy= or x-proxy header).",
                proxy_required=True,
                local_request=is_local,
                origin_reason=origin["reason"],
                accepted_proxy_formats=[
                    "host:port:user:pass",
                    "host:port",
                    "user:pass@host:port",
                    "http://user:pass@host:port",
                    "socks5://user:pass@host:port",
                ],
            )
    else:

        want_sticky = str(_pick(data, "sticky", "sticky_session", "pin") or "true").lower() \
            not in ("0", "false", "no", "off")
        try:
            sticky_token = sanitize_text(
                _pick(data, "session_token", "sticky_token") or (make_sticky_token() if want_sticky else None),
                "session_token", 64,
            )
        except InjectionError as exc:
            _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
                   code=exc.code, url=url, tampered=TAMPERED)
            return _error_response(400, exc.code, exc.detail, local_request=is_local)
        if sticky_token and not re.match(r"^[A-Za-z0-9_\-]{1,64}$", sticky_token):
            _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
                   code="bad_charset", url=url, tampered=TAMPERED)
            return _error_response(400, "bad_charset",
                                   "field 'session_token' may only contain A-Z a-z 0-9 _ -",
                                   local_request=is_local)

        proxy_strings = parse_proxy_list(raw_proxy)
        if not proxy_strings:
            _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
                   code="invalid_proxy", url=url, tampered=TAMPERED)
            return _error_response(400, "invalid_proxy", "no usable proxy entry", local_request=is_local)

        problems: List[Dict[str, Any]] = []
        for idx, entry in enumerate(proxy_strings):
            if want_sticky:
                token = sticky_token if (sticky_token and idx == 0) else make_sticky_token()
            else:
                token = None
            try:
                purl, pmasked = normalize_proxy(entry, token)
            except ProxyError as exc:
                problems.append({"proxy": entry[:60], "code": "invalid_proxy", "detail": str(exc)})
                continue
            proxy_plans.append({"url": purl, "masked": pmasked, "token": token})

        if not proxy_plans:
            _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
                   code="invalid_proxy", url=url, tampered=TAMPERED)
            return _error_response(
                400, "invalid_proxy",
                "; ".join(p["detail"] for p in problems) or "no usable proxy entry",
                problems=problems, local_request=is_local,
            )

        proxy_url = proxy_plans[0]["url"]
        masked = proxy_plans[0]["masked"]

        want_probe = str(_pick(data, "probe", "check_proxy") or "true").lower() \
            not in ("0", "false", "no", "off")
        if want_probe:
            probe_timeout = _as_float(_pick(data, "probe_timeout"), 8.0, 2.0, 25.0)
            healthy: List[Dict[str, Any]] = []
            for plan in proxy_plans:
                pr = await run_in_threadpool(probe_proxy, plan["url"], probe_timeout)
                proxy_probes.append(pr)
                if pr["tcp_ok"]:
                    healthy.append(plan)
            if not healthy:
                _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
                       code="proxy_unreachable", url=url, proxy_masked=masked, tampered=TAMPERED)
                return _error_response(
                    502, "proxy_unreachable",
                    "every supplied proxy failed the reachability probe — nothing was solved",
                    proxy_probes=proxy_probes,
                    local_request=is_local,
                    hint="check host/port/credentials; you can send several proxies "
                         "(array, or separated by | ) and the server falls over to the next one",
                )
            proxy_plans = healthy
            proxy_url = proxy_plans[0]["url"]
            masked = proxy_plans[0]["masked"]

    if not lang:
        lang = default_lang_for(url)
    js_langs = [p.split(";")[0].strip() for p in lang.split(",") if p.split(";")[0].strip()] or ["en-US", "en"]

    profile = resolve_browser_profile(ua_value)

    timeout = _as_float(_pick(data, "timeout"), DEFAULT_TIMEOUT, 3.0, 300.0)
    max_posts = _as_int(_pick(data, "max_posts"), DEFAULT_MAX_POSTS, 1, 100)
    attempts = _as_int(_pick(data, "attempts", "retries"), DEFAULT_ATTEMPTS, 1, 5)
    max_total_tries = _as_int(_pick(data, "max_tries"), 6, 1, 12)
    verbose = str(_pick(data, "verbose") or "").lower() in ("1", "true", "yes", "on")

    print(f"[SOLVE] {url} via {masked} (proxies={len(proxy_plans) or 'direct'}) "
          f"family={profile['family']} impersonate={profile['impersonate']} "
          f"hints={profile['send_client_hints']} local={is_local} "
          f"attempts={attempts} timeout={timeout}", flush=True)

    try:
        result = await run_in_threadpool(
            _blocking_solve,
            url,
            proxy_plans,
            entry_url,
            oidc_entry_url,
            lang,
            js_langs,
            timeout,
            max_posts,
            attempts,
            node_bin,
            verbose,
            ua_value,
            profile["impersonate"],
            profile["sec_ch_ua"],
            profile["send_client_hints"],
            max_total_tries,
        )
    except Exception as exc: 
        _audit(origin["peer"], is_local, "POST", "/solve", "rejected",
               code="solver_crash", url=url, proxy_masked=masked, tampered=TAMPERED)
        return _error_response(500, "solver_crash", f"{type(exc).__name__}: {exc}",
                               url=url, proxy=masked, local_request=is_local)

    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    cookies = result.get("cookies") or {}
    cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())

    winning = result.get("winning") or {}
    if winning:
        masked = winning.get("masked") or masked
        proxy_url = winning.get("url") or proxy_url
        sticky_token = winning.get("token") or sticky_token

    session_id = None
    sess = result.get("session")
    if sess is not None and result.get("ok"):
        session_id = uuid.uuid4().hex[:16]
        STORE.put(session_id, sess, proxy_url or "", masked, url)
    else:
        _safe_close(sess)

    ok = bool(result.get("ok"))
    print(f"[SOLVE] {'success' if ok else 'failed'} {url} via {masked} "
          f"in {elapsed_ms}ms (tries={result.get('tries')}/{result.get('attempts')})", flush=True)

    body: Dict[str, Any] = {
        "status": "success" if ok else "failed",
        "validated": ok,
        "url": url,
        "proxy": masked,
        "proxy_used": proxy_url is not None,
        "proxy_session_token": sticky_token,
        "local_request": is_local,
        "browser": {
            "family": profile["family"],
            "impersonate": profile["impersonate"],
            "client_hints_sent": profile["send_client_hints"],
            "user_agent": ua_value or "(solver default)",
        },
        "accept_language": lang,
        "abck": result.get("abck") or "",
        "cookie_header": cookie_header,
        "cookies": cookies,
        "xor85_fingerprint": result.get("fingerprint") or "",
        "session_id": session_id,
        "attempts": result.get("attempts"),
        "tries": result.get("tries"),
        "elapsed_ms": elapsed_ms,
        "timings": result.get("timings") or [],
    }
    if TAMPERED:
        body["integrity"] = {
            "ok": False,
            "tampered": INTEGRITY_STATE.get("tampered", []),
            "reason": INTEGRITY_STATE.get("reason"),
        }
    if proxy_probes:
        body["proxy_probe"] = proxy_probes
        ips = sorted({p["exit_ip"] for p in proxy_probes if p.get("exit_ip")})
        if ips:
            body["exit_ip"] = ips[0] if len(ips) == 1 else ips
    if result.get("proxy_errors"):
        body["proxy_errors"] = result["proxy_errors"][:12]
        body["proxies_tried"] = len({e.get("masked") for e in result["proxy_errors"]})
    if result.get("sessionID") or result.get("sessionData"):
        body["sessionID"] = result.get("sessionID", "")
        body["sessionData"] = result.get("sessionData", "")
    if not ok:
        err = result.get("error") or "solve failed"
        body["error"] = err
        hints: List[str] = []
        low_err = err.lower()
        if "failed to fetch akamai script" in low_err or "could not extract akamai" in low_err:
            if proxy_url and not sticky_token:
                hints.append(
                    "the telemetry script is IP-bound: on a rotating pool the page GET and the "
                    "script GET exit from different IPs and Akamai answers 404. Send "
                    "\"sticky\": true (default) so -session-<token> is appended to the proxy username."
                )
            if proxy_url and sticky_token:
                hints.append(
                    "sticky session was already pinned, so the provider may not honour "
                    "-session-<token>; check the provider's session-pinning syntax or use a "
                    "static/ISP proxy for this target."
                )
            hints.append(
                "pass \"verbose\": true and read the server log: every candidate URL is probed "
                "with its status/length so the wrong guess is visible."
            )
        if "~0~" not in (result.get("abck") or "") and (result.get("abck") or ""):
            hints.append(
                "the cookie came back ~-1~ (sensor posted but not trusted). This is almost always "
                "an IP/fingerprint mismatch, not a code bug: the exit IP must be residential and "
                "geo-consistent with accept-language, and the TLS fingerprint must match the "
                "user-agent. Try a static/ISP residential exit and \"max_posts\": 6."
            )
            if result.get("proxy_errors"):
                hints.append(
                    "the proxy also produced transport errors during the solve — see 'proxy_errors'. "
                    "A flaky exit will never validate; send several proxies and let the server rotate."
                )
        if "curl: (7)" in low_err or "curl: (28)" in low_err or "connection was reset" in low_err:
            hints.append("proxy connectivity problem — the exit node refused, timed out or reset.")
        if hints:
            body["hints"] = hints

    _audit(origin["peer"], is_local, "POST", "/solve",
           "success" if ok else "failed", url=url, proxy_masked=masked, tampered=TAMPERED)
    return JSONResponse(status_code=200 if ok else 502, content=body)


@app.post("/forward")
async def forward(req: Request):
    origin = classify_origin(req)
    is_local = bool(origin["is_local"])

    clen = req.headers.get("content-length") or ""
    if clen.isdigit() and int(clen) > MAX_BODY_BYTES:
        _audit(origin["peer"], is_local, "POST", "/forward", "rejected",
               code="payload_too_large", tampered=TAMPERED)
        return _error_response(413, "payload_too_large", f"request body exceeds {MAX_BODY_BYTES} bytes")

    if not is_local and not LIMITER.allow(origin["peer"]):
        _audit(origin["peer"], is_local, "POST", "/forward", "rejected",
               code="rate_limited", tampered=TAMPERED)
        return _error_response(429, "rate_limited", f"too many requests from {origin['peer']}")

    try:
        data = await extract_payload(req)
    except Exception:  
        _audit(origin["peer"], is_local, "POST", "/forward", "rejected",
               code="bad_request", tampered=TAMPERED)
        return _error_response(400, "bad_request", "unreadable request body")

    unknown = sorted(k for k in data if k not in FORWARD_ALLOWED_KEYS)
    if unknown:
        _audit(origin["peer"], is_local, "POST", "/forward", "rejected",
               code="unknown_parameter", url=data.get("url"), tampered=TAMPERED)
        return _error_response(
            400, "unknown_parameter",
            f"unknown parameter(s): {', '.join(unknown[:10])}",
            unknown_parameters=unknown[:20], local_request=is_local,
        )

    try:
        raw_proxy = _pick(data, "proxy", "proxy_url")
        if raw_proxy is not None:
            sanitize_text(raw_proxy, "proxy", MAX_FIELD_LEN)
        url = validate_target_url(_pick(data, "url", "target_url"), allow_private=is_local)
        headers = sanitize_headers(data.get("headers"))
        method = (sanitize_text(_pick(data, "method"), "method", 16) or "GET").upper()
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            raise InjectionError("bad_method", f"method '{method}' is not allowed")
        session_id = sanitize_text(_pick(data, "session_id", "sid"), "session_id", 64)
        if session_id and not re.match(r"^[A-Za-z0-9_\-]{1,64}$", session_id):
            raise InjectionError("bad_charset", "field 'session_id' contains disallowed characters")
        raw_body = _pick(data, "data")
        if raw_body is not None:
            raw_body = sanitize_text(raw_body, "data", 256 * 1024)
        json_body = _pick(data, "json_data", "json")
        _check_number(_pick(data, "timeout"), "timeout")
    except InjectionError as exc:
        _audit(origin["peer"], is_local, "POST", "/forward", "rejected",
               code=exc.code, url=data.get("url"), tampered=TAMPERED)
        return _error_response(400, exc.code, exc.detail, local_request=is_local)

    proxy_url: Optional[str]
    if raw_proxy is None or not str(raw_proxy).strip():
        if is_local and ALLOW_LOCAL_NO_PROXY:
            proxy_url, masked = None, "(direct: local loopback request)"
        else:
            _audit(origin["peer"], is_local, "POST", "/forward", "rejected",
                   code="proxy_required", url=url, tampered=TAMPERED)
            return _error_response(
                400, "proxy_required",
                "forwarding without a proxy is not allowed. send 'proxy' as host:port:user:pass",
                proxy_required=True,
                local_request=is_local,
                origin_reason=origin["reason"],
            )
    else:
        try:
            proxy_url, masked = normalize_proxy(raw_proxy)
        except ProxyError as exc:
            _audit(origin["peer"], is_local, "POST", "/forward", "rejected",
                   code="invalid_proxy", url=url, tampered=TAMPERED)
            return _error_response(400, "invalid_proxy", str(exc), local_request=is_local)

    timeout = _as_float(_pick(data, "timeout"), FORWARD_TIMEOUT, 1.0, 180.0)

    item = STORE.get(session_id, proxy_url or "") if session_id else None
    if item:
        sess = item["session"]
        reused = True
    else:
        from curl_cffi import requests as c_requests

        ua_raw = sanitize_text(_pick(data, "user_agent", "ua"), "user_agent", MAX_UA_LEN) if _pick(data, "user_agent", "ua") else None
        prof = resolve_browser_profile(ua_raw)
        sess_kwargs: Dict[str, Any] = {}
        if prof["impersonate"]:
            sess_kwargs["impersonate"] = prof["impersonate"]
        sess = c_requests.Session(**(sess_kwargs or {"impersonate": "chrome120"}))
        if proxy_url:
            sess.proxies = {"http": proxy_url, "https": proxy_url}
        reused = False
        if session_id:
            STORE.put(session_id, sess, proxy_url or "", masked, url)

    print(f"[FORWARD] {method} {url} via {masked} (reused={reused}, local={is_local})", flush=True)

    def _do() -> Any:
        if method in ("POST", "PUT", "PATCH"):
            fn = {"POST": sess.post, "PUT": sess.put, "PATCH": sess.patch}[method]
            if json_body is not None:
                return fn(url, json=json_body, headers=headers, timeout=timeout)
            return fn(url, data=raw_body, headers=headers, timeout=timeout)
        if method == "HEAD":
            return sess.head(url, headers=headers, timeout=timeout)
        if method == "DELETE":
            return sess.delete(url, headers=headers, timeout=timeout)
        return sess.get(url, headers=headers, timeout=timeout)

    try:
        r = await run_in_threadpool(_do)
    except Exception as exc:  
        _audit(origin["peer"], is_local, "POST", "/forward", "rejected",
               code="forward_failed", url=url, proxy_masked=masked, tampered=TAMPERED)
        return _error_response(502, "forward_failed", f"{type(exc).__name__}: {exc}",
                               url=url, proxy=masked, local_request=is_local)

    _audit(origin["peer"], is_local, "POST", "/forward", "forwarded",
           url=url, proxy_masked=masked, tampered=TAMPERED)
    return {
        "status_code": r.status_code,
        "headers": dict(r.headers),
        "body": r.text,
        "url": url,
        "proxy": masked,
        "local_request": is_local,
        "session_id": session_id,
        "session_reused": reused,
    }


@app.get("/sessions")
def sessions() -> Dict[str, Any]:
    items = STORE.list()
    return {"count": len(items), "sessions": items}


@app.delete("/sessions")
def sessions_clear() -> Dict[str, Any]:
    return {"cleared": STORE.clear()}



def main() -> None:
    parser = argparse.ArgumentParser(description="Akamai v3 solver server (proxy-mandatory)")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8085")))
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    print("=" * 74)
    print(" Akamai Bot Manager v3 Solver Server  (PROXY MANDATORY)")
    print(f" listening : http://{args.host}:{args.port}")
    print(" solve     : POST /solve  {url, proxy}")
    print(" proxy fmt : host:port:user:pass")
    print(" rule      : /solve without proxy -> HTTP 400 proxy_required")
    print("=" * 74, flush=True)

    uvicorn.run(
        "akamai_proxy_server:app" if args.reload else app,
        host=args.host,
        port=args.port,
        log_level="info",
        reload=args.reload,
    )


if __name__ == "__main__":
    main()
