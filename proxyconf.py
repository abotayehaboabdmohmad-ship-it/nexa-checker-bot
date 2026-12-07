"""Central proxy configuration for the checker bot.

Precedence (highest first):
  1. ``CHECKER_PROXY`` env var — a proxy the user supplies himself
     (a private proxy always wins over the scraped pool).
  2. ``proxy_pool.json`` next to this file — the scraped free-proxy
     pool (best lowest-latency anonymous proxy first, refreshed by a
     cron every 10 min). Missing / empty / stale (older than 30 min)
     pool -> direct, and the caller is told so.
  3. No proxy -> direct requests (unchanged behaviour).

The sandbox's own HTTP_PROXY/HTTPS_PROXY egress vars are NOT read
here on purpose: they are the sandbox's transport, not the user's
proxy choice. (``requests`` still applies them by default when no
proxy is configured on the session — that is the normal sandbox
route, unchanged.)

SAFETY: scraped free proxies are UNTRUSTED — their operators can see
the traffic, including session cookies. The checker uses the pool
proxy for session-carrying requests only because the user explicitly
asked for proxy use. Prefer CHECKER_PROXY (a private proxy) for
anything sensitive. Proxy contents are never logged beyond
host:port/latency — never credentials, never cookie/token values.

One shared helper: every service module routes through
``make_session()`` so Netflix / Max / Crunchyroll / Spotify / Prime
Video all use the same proxy + the same fallback (a proxy connect
failure falls back to the normal route once, never hangs, never
loops).
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone

import requests

log = logging.getLogger(__name__)

ENV_VAR = "CHECKER_PROXY"
POOL_FILENAME = "proxy_pool.json"
# A pool older than this is stale -> ignore it and go direct.
POOL_MAX_AGE_S = 30 * 60
# The resolved proxy is cached briefly so the pool file is not
# re-read on every request (it refreshes every 10 min anyway).
_CONFIG_CACHE_TTL_S = 60

_cache = {"at": 0.0, "info": None}


def parse_proxy_url(url):
    """Parse a proxy URL into its parts, or None when unusable.

    Accepts http:// and https:// with optional auth
    (user:pass@host:port). Returns {"url", "scheme", "host", "port",
    "auth", "display"} where display is "host:port" — the only form
    ever shown or logged (never credentials).
    """
    if not url or not isinstance(url, str):
        return None
    text = url.strip()
    if not text:
        return None
    # Tolerate a bare "host:port" (assume http).
    if "://" not in text:
        text = "http://" + text
    try:
        from urllib.parse import urlparse
        parts = urlparse(text)
    except Exception:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    host = parts.hostname
    if not host:
        return None
    port = parts.port
    return {"url": text, "scheme": scheme, "host": host,
            "port": port, "auth": bool(parts.username),
            "display": "%s:%s" % (host, port if port else
                                  (443 if scheme == "https" else 80))}


def proxy_dict(url):
    """A requests proxies dict for one proxy URL, or None."""
    parsed = parse_proxy_url(url)
    if parsed is None:
        return None
    return {"http": parsed["url"], "https": parsed["url"]}


def _pool_path():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        POOL_FILENAME)


def _parse_updated_at(value):
    """ISO timestamp -> epoch seconds, or None when unparseable."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def load_pool(path=None, now=None):
    """The scraped pool as a validated list, best first — or [].

    Accepts {"proxies": [...]} or a bare list. Each entry is a dict
    {host, port, scheme, latency_ms, anonymity} or a proxy URL
    string. Stale (>30 min by updated_at or file mtime), missing,
    empty, or unreadable pool -> []. Non-anonymous entries are
    skipped (a proxy that identifies the user is not usable here).
    """
    path = path or _pool_path()
    now = now if now is not None else time.time()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        entries = data.get("proxies") or []
        updated = _parse_updated_at(data.get("updated_at"))
    elif isinstance(data, list):
        entries = data
        updated = None
    else:
        return []
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = None
    newest = max([v for v in (updated, mtime) if v is not None],
                 default=None)
    if newest is not None and now - newest > POOL_MAX_AGE_S:
        return []
    out = []
    for entry in entries or []:
        if isinstance(entry, str):
            parsed = parse_proxy_url(entry)
            if parsed is None:
                continue
            out.append({"url": parsed["url"], "host": parsed["host"],
                        "port": parsed["port"],
                        "scheme": parsed["scheme"],
                        "latency_ms": None,
                        "display": parsed["display"]})
            continue
        if not isinstance(entry, dict):
            continue
        if str(entry.get("anonymity") or "").lower() != "anonymous":
            continue
        host = entry.get("host")
        port = entry.get("port")
        scheme = str(entry.get("scheme") or "http").lower()
        if not host or scheme not in ("http", "https"):
            continue
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        latency = entry.get("latency_ms")
        try:
            latency = float(latency) if latency is not None else None
        except (TypeError, ValueError):
            latency = None
        url = "%s://%s:%d" % (scheme, host, port)
        out.append({"url": url, "host": host, "port": port,
                    "scheme": scheme, "latency_ms": latency,
                    "display": "%s:%d" % (host, port)})
    out.sort(key=lambda e: (e["latency_ms"] is None,
                           e["latency_ms"] or 0))
    return out


def get_proxy_info(env=None, pool_path=None, now=None):
    """The resolved proxy: {"proxies", "source", "display", "note"}.

    ``source`` is "env" (CHECKER_PROXY), "pool" (scraped pool best),
    or None (direct). ``display`` is "host:port" — safe to show/log.
    ``note`` explains a direct fallback (e.g. pool stale) for the
    result detail. ``env``/``pool_path``/``now`` are injectable for
    tests. Result cached for _CONFIG_CACHE_TTL_S.
    """
    now = now if now is not None else time.time()
    if (env is None and pool_path is None
            and _cache["info"] is not None
            and now - _cache["at"] < _CONFIG_CACHE_TTL_S):
        return _cache["info"]
    environ = env if env is not None else os.environ
    env_value = environ.get(ENV_VAR)
    parsed = parse_proxy_url(env_value) if env_value else None
    if parsed is not None:
        info = {"proxies": {"http": parsed["url"],
                            "https": parsed["url"]},
                "source": "env", "display": parsed["display"],
                "note": None}
    else:
        pool = load_pool(pool_path, now=now)
        if pool:
            best = pool[0]
            info = {"proxies": {"http": best["url"],
                                "https": best["url"]},
                    "source": "pool", "display": best["display"],
                    "note": None}
        else:
            note = None
            if env_value:
                note = ("CHECKER_PROXY is set but unusable "
                        "(bad URL) — using direct")
            else:
                path = pool_path or _pool_path()
                if os.path.exists(path):
                    note = ("proxy pool is stale/empty — using direct")
                else:
                    note = None
            info = {"proxies": None, "source": None, "display": None,
                    "note": note}
    if env is None and pool_path is None:
        _cache["at"] = now
        _cache["info"] = info
    return info


def get_proxy_dict(env=None, pool_path=None, now=None):
    """A requests proxies dict for the configured proxy, or None."""
    return get_proxy_info(env=env, pool_path=pool_path,
                          now=now).get("proxies")


def describe_proxy(env=None, pool_path=None, now=None):
    """One short line describing the proxy route (safe to show)."""
    info = get_proxy_info(env=env, pool_path=pool_path, now=now)
    if info.get("proxies"):
        return "proxy: %s %s" % (info["source"], info["display"])
    return info.get("note") or "proxy: direct"


class ProxyFallbackSession(requests.Session):
    """A requests session with proxy + one direct fallback.

    The configured proxy (if any) is applied to the session. When a
    request fails to CONNECT through it (ProxyError / ConnectTimeout
    / ConnectionError — the proxy is down, not the target), the
    session retries the request ONCE without the configured proxy
    (env proxies, if any, still apply — in the sandbox that is the
    normal egress route) and records ``proxy_fell_back = True`` so
    callers can note it in the result detail. A ReadTimeout is NOT
    retried here: the request may already have reached the server
    (and the per-GET retry in the service modules handles transient
    timeouts). Never loops, never hangs beyond the request timeout.
    """

    def __init__(self, proxies=None):
        super().__init__()
        self._configured_proxies = dict(proxies or {})
        self.proxy_fell_back = False
        if self._configured_proxies:
            self.proxies.update(self._configured_proxies)

    def request(self, method, url, **kwargs):
        try:
            return super().request(method, url, **kwargs)
        except (requests.exceptions.ProxyError,
                requests.exceptions.ConnectTimeout,
                requests.exceptions.ConnectionError):
            if not self._configured_proxies or self.proxy_fell_back:
                raise
            self.proxy_fell_back = True
            log.warning("proxy %s failed to connect — falling back "
                        "to the normal route for %s %s",
                        self._configured_proxies.get("http"),
                        method, url)
            self.proxies = {}
            return super().request(method, url, **kwargs)


def make_session(proxies=None):
    """A session for a service request: configured proxy + fallback.

    ``proxies`` is an optional requests proxies dict; when None the
    current proxy config (env > pool > direct) is used.
    """
    if proxies is None:
        proxies = get_proxy_dict()
    return ProxyFallbackSession(proxies)
