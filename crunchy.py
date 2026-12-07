"""Crunchyroll TV login for the checker bot (requests-only, no browser).

The user sends the 6-character code from their TV; the bot tries the
loaded Crunchyroll accounts one by one until one links the TV.

Technique — from the user's own script crunchyroll_tv.py (read, NOT
run as-is: it imports modules that do not exist here and installs
cloudscraper in code; only its endpoints/headers/flow are used here)
plus live probes on beta-api.crunchyroll.com:

  - Token exchange: POST https://beta-api.crunchyroll.com/auth/v1/token
    Basic auth base64("noaihdevm_6iyg0a8l0q:") — the public yt-dlp
    logged-in web client id. Form body: grant_type=etp_rt_cookie +
    device_id + device_type ("Chrome on Windows") + scope=
    offline_access. The `etp_rt` cookie MUST be sent as a COOKIE —
    as a form field alone it fails with 400 missing_required_field.
    Response: access_token, account_id, profile_id, country,
    expires_in (300). The token is short-lived; etp_rt does not
    rotate, so re-exchange any time.
  - Capture (Bearer token, beta-api):
      GET /accounts/v1/me -> email, phone, external_id, created,
        email_verified, has_password.
      GET /accounts/v1/me/profile -> profile_name, profile_type,
        languages, maturity_rating.
      GET /subs/v1/subscriptions/{external_id}/products -> items with
        sku, name, description, source, cycle_duration, effective_date,
        is_cancelled, active_free_trial.
      GET /subs/v1/subscriptions/{external_id}/benefits ->
        subscription_country, benefits incl. concurrent_streams.N.
      GET /subs/v1/subscriptions/{external_id} -> direct-subscription
        object; its next_renewal_date is the zero date
        "0001-01-01T00:00:00Z" and is_active false on iTunes-billed
        accounts — the real subscription lives in products/benefits,
        so the zero date is NEVER shown as a date.
    Plan from concurrent streams: 1=FAN, 4=MEGA FAN, 6=ULTIMATE FAN
    (fallback: sku/name containing "mega"/"ultimate"/"fan").
  - Activation: POST https://beta-api.crunchyroll.com/auth/v1/device
    Bearer + Origin https://www.crunchyroll.com + Referer
    https://www.crunchyroll.com/activate, JSON {"user_code": CODE}.
    Success = HTTP 200 (body is {"client_name": ...}, e.g. cr_ps5).
    Errors: user_code_activation_failure / "forbidden" in code ->
    invalid or expired code; "not_found" -> code not found;
    data_validation_error -> malformed code.
  - www.crunchyroll.com is Cloudflare-blocked for plain requests
    (403/000); beta-api works with plain requests. Do NOT use
    cloudscraper or any Cloudflare bypass — beta-api is enough.

Auto-renewal / expiry — investigated live, honestly unavailable:
  GET /subs/v4/accounts/{profile_id}/subscriptions returns 403
  (empty body) even with full browser-like headers (Android Chrome
  mobile UA, Origin/Referer activate, ETP-Anonymous-Id) AND the
  session cookies. The subs-detail next_renewal_date is the zero
  date. So no expiry/next-billing date is exposed: the capture shows
  "—" for it, and auto-renew is derived from the product itself —
  is_cancelled=false + cycle P1M means it renews monthly unless
  cancelled. Never invent a date.

Payment "last 4" — investigated live, not exposed:
  GET /subs/v1/subscriptions/{external_id}/payment-methods and
  GET /accounts/v1/me/payment-methods both return 404. The
  subscription source is "itunes", i.e. Apple bills it — there is
  no card on file with Crunchyroll at all, so no last-4 exists to
  show. The capture says "billed via iTunes".

Cookie parsing is deliberately defensive ("smart"): cookie files
arrive scattered/messy — see parse_cookie_text. Only `etp_rt` is
required; everything else is best-effort.

Live evidence (2026-12-07, parent agent): the known account is
franfxx9@gmail.com, profile Franfxx (aggretsuko), country US,
MEGA FAN via iTunes monthly, effective 2026-08-30, not cancelled.
Codes EG2XP4 and QQ9YV2 both returned 200 {"client_name":"cr_ps5"};
re-submitting QQ9YV2 afterwards returned 400
user_code_activation_failure (code consumed/single-use) — a
consumed code must expect activation_failed, never success.

Cookie/token VALUES are never printed, logged, or stored; only
cookie names and capture fields are used.
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import re
import uuid
from datetime import datetime

import requests

import proxyconf  # noqa: E402  (central proxy config + fallback)

import uiformat

TV_TIMEOUT = 30
# A Crunchyroll TV code lives ~1-6 min (the TV rotates it); at
# ~5-10s per attempt the first accounts are the ones that matter.
MAX_ACCOUNTS_PER_CODE = 30

TOKEN_URL = "https://beta-api.crunchyroll.com/auth/v1/token"
API_BASE = "https://beta-api.crunchyroll.com"
DEVICE_URL = "https://beta-api.crunchyroll.com/auth/v1/device"

# Public yt-dlp logged-in web client id (Basic auth, no secret).
_BASIC_AUTH = "Basic " + base64.b64encode(
    b"noaihdevm_6iyg0a8l0q:").decode()

USER_AGENT = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/137.0.0.0 Mobile Safari/537.36")
ORIGIN = "https://www.crunchyroll.com"
REFERER = "https://www.crunchyroll.com/activate"

PLAN_MAP = {"1": "FAN", "4": "MEGA FAN", "6": "ULTIMATE FAN"}

# A code is 6 alnum chars (the script also dashes 8-char codes as
# XXXX-XXXX). At least the shape is enforced; letters vs digits do
# not matter — a TV code is code-global, not per-account.
_CODE_6_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z0-9]{6})(?![A-Za-z0-9])")
_CODE_8_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z0-9]{8})(?![A-Za-z0-9])")
_ZERO_DATE = "0001-01-01T00:00:00Z"


def normalize_crunchy_code(text):
    """Normalise a pasted Crunchyroll TV code, or None.

    Uppercase, strip spaces/dashes. 6 alnum chars stay as-is;
    8 alnum chars are dashed XXXX-XXXX (the reference script's
    convention). Anything else is not a code.
    """
    if not text:
        return None
    compact = re.sub(r"[\s\-]+", "", str(text)).upper()
    if len(compact) == 6 and compact.isalnum():
        return compact
    if len(compact) == 8 and compact.isalnum():
        return "%s-%s" % (compact[:4], compact[4:])
    return None


def extract_crunchy_code(text):
    """The Crunchyroll TV code in a message, or None.

    Accepts "QQ9YV2", "qq9yv2", "QQ9Y-V2", a code embedded in other
    text, and 8-char codes (dashed on return). A longer alnum run
    (9+ chars) is not a code.
    """
    if not text:
        return None
    compact = re.sub(r"[\s\-]+", "", str(text)).upper()
    if len(compact) in (6, 8) and compact.isalnum():
        return normalize_crunchy_code(compact)
    match = _CODE_6_RE.search(str(text).upper())
    if match:
        return match.group(1)
    match = _CODE_8_RE.search(str(text).upper())
    if match:
        raw = match.group(1)
        return "%s-%s" % (raw[:4], raw[4:])
    return None


# ---------------------------------------------------------------- cookies
# etp_rt fallbacks: the structured passes missed it, so scan the raw
# text. `etp_rt=<value>` (quoted or not) or `etp_rt <value>` (space
# separated, Netscape-ish). Minimum 8 chars so a word like "cookie"
# after "etp_rt" in prose never matches. etp_rt is a UUID in
# practice, but the charset stays permissive on purpose.
_ETP_RT_EQ_RE = re.compile(
    r'etp_rt\s*=\s*"?([A-Za-z0-9][A-Za-z0-9_\-]{7,})"?')
_ETP_RT_WS_RE = re.compile(
    r'etp_rt\s+([A-Za-z0-9][A-Za-z0-9_\-]{7,})')
# Cookie-Editor / EditThisCookie entries embedded anywhere, either
# key order: {"name": "...", "value": "..."}.
_JSON_NV_RE = re.compile(
    r'"name"\s*:\s*"([^"]+)"\s*,\s*"value"\s*:\s*"([^"]*)"')
_JSON_VN_RE = re.compile(
    r'"value"\s*:\s*"([^"]*)"\s*,\s*"name"\s*:\s*"([^"]+)"')


def _cookie_set(cookies, name, value):
    """Store one cookie, defensively.

    Names with whitespace/=/; are garbage, not cookies. Empty values
    never clobber a non-empty one (duplicate names: last non-empty
    value wins). Never raises.
    """
    try:
        name = (name or "").strip()
        value = (value or "").strip().strip('"').strip()
    except Exception:
        return
    if not name or not value:
        return
    if any(ch.isspace() or ch in "=;" for ch in name):
        return
    cookies[name] = value


def _absorb_json(cookies, raw):
    """Pull cookies out of a parsed JSON value (list or dict)."""
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                _cookie_set(cookies, item.get("name"),
                            item.get("value") or item.get("val"))
        return
    if isinstance(raw, dict):
        for key in ("cookies", "data", "items", "list"):
            if isinstance(raw.get(key), list):
                _absorb_json(cookies, raw[key])
                return
        # A plain {name: value} mapping.
        if raw and all(isinstance(v, str) for v in raw.values()):
            for name, value in raw.items():
                _cookie_set(cookies, name, value)


def _looks_netscape(parts):
    """Do 7+ whitespace-separated fields look like a Netscape line?

    domain TRUE/FALSE path TRUE/FALSE expiry name value — the flags
    and the leading "/" path are the signature; without them a
    7-word garbage line must not become a fake cookie.
    """
    try:
        return (parts[1].upper() in ("TRUE", "FALSE")
                and parts[3].upper() in ("TRUE", "FALSE")
                and parts[2].startswith("/")
                and parts[4].isdigit())
    except Exception:
        return False


def _absorb_header_chunks(cookies, line):
    """Pull name=value pairs out of a raw header / bare line.

    Splits on ";" so "a=b; c=d" yields both, and a bare "a=b" yields
    one. Lines without "=" yield nothing. Never raises.
    """
    try:
        for chunk in line.split(";"):
            if "=" not in chunk:
                continue
            name, _, value = chunk.partition("=")
            _cookie_set(cookies, name, value)
    except Exception:
        pass


def parse_cookie_text(text):
    """Parse a Crunchyroll cookie export — format-agnostic.

    One file may contain ANY mix of: Netscape tab-separated lines
    (with or without the "# Netscape HTTP Cookie File" header, with
    or without "#HttpOnly_" domain prefixes, some lines
    tab-separated and others space-separated), JSON cookie arrays
    (Cookie-Editor / EditThisCookie, or a dict with cookies/data/
    items/list keys), raw Cookie header strings ("name=value;
    name=value"), bare "name=value" lines, and free text with
    cookies embedded anywhere.

    Tolerates blank lines, comment/garbage lines, extra whitespace,
    CRLF, BOM, duplicate names (last non-empty value wins), lines
    with missing fields, and cookies scattered out of order.
    etp_rt is recovered even from a mess: structured parsing first,
    then a regex scan of the whole text. Returns {name: value}.
    Never crashes, never raises on malformed input — worst case it
    returns {} (or a partial dict). Values are returned for the
    caller's session only — callers must never print them.
    """
    cookies = {}
    try:
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text).decode("utf-8", errors="replace")
        if not text:
            return cookies
        text = text.replace("\ufeff", "")
        text = text.replace("\r\n", "\n").replace("\r", "\n")

        # Whole-document JSON (a pure export).
        stripped = text.strip()
        if stripped.startswith("[") or stripped.startswith("{"):
            try:
                _absorb_json(cookies, json.loads(stripped))
            except Exception:
                pass
        # JSON name/value entries embedded anywhere (mixed files).
        for match in _JSON_NV_RE.finditer(text):
            _cookie_set(cookies, match.group(1), match.group(2))
        for match in _JSON_VN_RE.finditer(text):
            _cookie_set(cookies, match.group(2), match.group(1))

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("#") and not line.startswith("#HttpOnly_"):
                continue
            if line.startswith("#HttpOnly_"):
                line = line[len("#HttpOnly_"):]
            if "\t" in line:
                parts = line.split("\t")
                if len(parts) >= 7:
                    _cookie_set(cookies, parts[5], parts[6])
                elif "=" in line:
                    _absorb_header_chunks(cookies, line)
                continue
            parts = line.split(None, 6)
            if len(parts) >= 7 and _looks_netscape(parts):
                _cookie_set(cookies, parts[5], parts[6])
                continue
            _absorb_header_chunks(cookies, line)

        # etp_rt rescue: scan the raw text when structured parsing
        # missed it (scattered/messy exports).
        if not cookies.get("etp_rt"):
            for rx in (_ETP_RT_EQ_RE, _ETP_RT_WS_RE):
                match = rx.search(text)
                if match and match.group(1):
                    cookies["etp_rt"] = match.group(1)
                    break
    except Exception:
        # Never crash on malformed input — return what we have.
        pass
    return cookies


def parse_crunchy_cookies_bytes(data):
    """Parse uploaded bytes (txt/json) into {name: value}."""
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    return parse_cookie_text(text)


def validate_cookies(cookies):
    """Only `etp_rt` is actually required for the exchange."""
    if not (cookies or {}).get("etp_rt"):
        return False, "Missing required cookie: etp_rt"
    return True, "ok"


def crunchy_capture(cookies):
    """Capture skeleton: everything the export itself exposes.

    API fields stay None/"—" until a live exchange fills them in.
    """
    return {
        "email": None,
        "phone": None,
        "full_name": None,
        "profile_name": None,
        "profile_type": None,
        "plan": None,
        "plan_sku": None,
        "plan_detail": None,
        "streams": None,
        "country": None,
        "subscription": None,
        "account_id": None,
        "external_id": None,
        "status": None,
        "member_since": None,
        "next_billing": None,
        "auto_renew": None,
        "payment": {},
        "payment_source": None,
        "devices": [],
        "profiles": [],
        "benefits": [],
        "effective_date": None,
        "is_cancelled": None,
        "email_verified": None,
        "has_password": None,
        "languages": {},
        "maturity_rating": None,
        "has_session_token": bool((cookies or {}).get("etp_rt")),
    }


# ---------------------------------------------------------------- URLs
def token_url():
    return TOKEN_URL


def me_url():
    return API_BASE + "/accounts/v1/me"


def profile_url():
    return API_BASE + "/accounts/v1/me/profile"


def products_url(external_id):
    return (API_BASE + "/subs/v1/subscriptions/%s/products"
            % external_id)


def benefits_url(external_id):
    return (API_BASE + "/subs/v1/subscriptions/%s/benefits"
            % external_id)


def subs_detail_url(external_id):
    return API_BASE + "/subs/v1/subscriptions/%s" % external_id


def subs_v4_url(profile_id):
    return (API_BASE + "/subs/v4/accounts/%s/subscriptions"
            % profile_id)


def device_url():
    return DEVICE_URL


# ---------------------------------------------------------------- HTTP
def _anon_id(cookies):
    """ETP-Anonymous-Id header: the export's ajs_anonymous_id, else
    a fresh uuid (the reference script does the same)."""
    return (cookies or {}).get("ajs_anonymous_id") or str(uuid.uuid4())


def _token_headers(cookies):
    return {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": _BASIC_AUTH,
        "Origin": ORIGIN,
        "Referer": REFERER,
        "ETP-Anonymous-Id": _anon_id(cookies),
    }


def _api_headers(token, cookies):
    return {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Authorization": "Bearer %s" % token,
        "Origin": ORIGIN,
        "Referer": REFERER,
        "ETP-Anonymous-Id": _anon_id(cookies),
    }


def _default_http(method, url, headers=None, data=None, cookies=None,
                  is_json=False):
    """One plain-requests call. Returns {"status", "json"|None,
    "text", "error"|None}. ``cookies`` are sent as a cookie jar
    (the etp_rt exchange reads etp_rt from the Cookie header, not
    the body). ``is_json`` sends data as a JSON body, else as a
    form body. Never raises — failures come back as error."""
    try:
        session = proxyconf.make_session()
        for name, value in (cookies or {}).items():
            session.cookies.set(name, value,
                                domain="beta-api.crunchyroll.com")
        kwargs = {"headers": headers or {}, "timeout": TV_TIMEOUT}
        if data is not None:
            if is_json:
                kwargs["json"] = data
            else:
                kwargs["data"] = data
        resp = session.request(method, url, **kwargs)
    except Exception as exc:  # noqa: BLE001 - never crash the loop
        return {"status": None, "json": None, "text": "",
                "error": type(exc).__name__}
    data_out = None
    ctype = resp.headers.get("Content-Type", "")
    if "json" in ctype:
        try:
            data_out = resp.json()
        except Exception:
            data_out = None
    return {"status": resp.status_code, "json": data_out,
            "text": resp.text or "", "error": None}


def exchange_token(cookies, http_fn=None):
    """Exchange the etp_rt cookie for an access token.

    Returns {"ok", "token", "account_id", "profile_id", "country",
    "expires_in", "detail"}. A 400/401 is a dead cookie, not an
    infra error — the token is never printed or stored beyond this
    call's return value (callers must treat it as transient).
    """
    http = http_fn or _default_http
    ok, msg = validate_cookies(cookies)
    if not ok:
        return {"ok": False, "token": None, "account_id": None,
                "profile_id": None, "country": None, "expires_in": None,
                "detail": msg}
    data = {
        "grant_type": "etp_rt_cookie",
        "device_id": (cookies or {}).get("device_id") or str(uuid.uuid4()),
        "device_type": "Chrome on Windows",
        "scope": "offline_access",
    }
    resp = http("POST", TOKEN_URL, headers=_token_headers(cookies),
                data=data, cookies=cookies, is_json=False)
    if resp.get("error"):
        return {"ok": False, "token": None, "account_id": None,
                "profile_id": None, "country": None, "expires_in": None,
                "detail": "token exchange failed: %s" % resp["error"]}
    status = resp.get("status")
    body = resp.get("json") or {}
    if status == 200 and body.get("access_token"):
        return {"ok": True, "token": body["access_token"],
                "account_id": body.get("account_id"),
                "profile_id": body.get("profile_id"),
                "country": body.get("country"),
                "expires_in": body.get("expires_in"),
                "detail": "token ok"}
    if status in (400, 401):
        return {"ok": False, "token": None, "account_id": None,
                "profile_id": None, "country": None, "expires_in": None,
                "detail": "cookie expired or invalid (HTTP %s)"
                          % status}
    return {"ok": False, "token": None, "account_id": None,
            "profile_id": None, "country": None, "expires_in": None,
            "detail": "token exchange failed (HTTP %s)" % status}


# ---------------------------------------------------------------- capture
def _parse_me(body):
    out = {}
    if not isinstance(body, dict):
        return out
    for key in ("email", "phone", "external_id", "account_id",
                "created", "email_verified", "has_password"):
        if body.get(key) is not None:
            out[key] = body.get(key)
    if body.get("created"):
        out["member_since"] = str(body["created"])[:10]
    return out


def _parse_profile(body):
    out = {}
    if not isinstance(body, dict):
        return out
    if body.get("profile_name"):
        out["profile_name"] = body["profile_name"]
        out["full_name"] = body["profile_name"]
    if body.get("profile_type"):
        out["profile_type"] = body["profile_type"]
    if body.get("maturity_rating"):
        out["maturity_rating"] = body["maturity_rating"]
    langs = {}
    for key in ("preferred_app_language",
                "preferred_communication_language",
                "preferred_content_audio_language",
                "preferred_content_subtitle_language"):
        if body.get(key):
            langs[key] = body[key]
    if langs:
        out["languages"] = langs
    return out


def _parse_products(body):
    """First subscription product item -> plan fields.

    Returns {} when there is no product (free account)."""
    items = ((body or {}).get("items") or []) if isinstance(body, dict) \
        else []
    item = items[0] if items and isinstance(items[0], dict) else None
    if not item:
        return {}
    product = item.get("product") or {}
    out = {}
    if product.get("sku"):
        out["plan_sku"] = product["sku"]
    if product.get("description"):
        out["plan_detail"] = product["description"]
    if product.get("name"):
        out["plan_name"] = product["name"]
    if item.get("source"):
        out["payment_source"] = item["source"]
    if item.get("cycle_duration"):
        out["cycle_duration"] = item["cycle_duration"]
    elif product.get("cycle_duration"):
        # Live shape: cycle_duration lives on the product, not the
        # subscription item (P1M = monthly).
        out["cycle_duration"] = product["cycle_duration"]
    if item.get("effective_date"):
        out["effective_date"] = str(item["effective_date"])[:10]
    if item.get("is_cancelled") is not None:
        out["is_cancelled"] = item["is_cancelled"]
    if item.get("active_free_trial") is not None:
        out["active_free_trial"] = item["active_free_trial"]
    return out


def _parse_benefits(body):
    """Benefits collection -> country, streams, benefit names."""
    out = {}
    if not isinstance(body, dict):
        return out
    if body.get("subscription_country"):
        out["country"] = body["subscription_country"]
    names = []
    streams = None
    for item in (body.get("items") or []):
        if not isinstance(item, dict):
            continue
        benefit = item.get("benefit")
        if not benefit:
            continue
        names.append(benefit)
        if benefit.startswith("concurrent_streams."):
            streams = benefit.rsplit(".", 1)[-1]
    if names:
        out["benefits"] = names
    if streams:
        out["streams"] = streams
    return out


def _parse_subs_detail(body):
    """Direct-subscription object. Its next_renewal_date is the zero
    date ("0001-01-01T00:00:00Z") on third-party (iTunes) accounts —
    that is NOT a date and is dropped here. is_active refers to the
    direct subscription, not the iTunes one, so it is not used as a
    plan signal either."""
    out = {}
    if not isinstance(body, dict):
        return out
    renewal = body.get("next_renewal_date")
    if renewal and renewal != _ZERO_DATE:
        out["next_billing"] = str(renewal)[:10]
    if body.get("country_code"):
        out.setdefault("country", body["country_code"])
    return out


def _parse_subs_v4(body):
    """subs v4 subscriptions -> nextRenewalDate (expiry).

    The endpoint returns 403 via plain requests in practice, so this
    is only ever filled from a mocked/allowed response — kept for
    completeness and for the day the route answers."""
    out = {}
    if isinstance(body, dict):
        if body.get("nextRenewalDate"):
            out["next_billing"] = str(body["nextRenewalDate"])[:10]
        items = body.get("items") or body.get("subscriptions") or []
        for item in items:
            if isinstance(item, dict) and item.get("nextRenewalDate"):
                out["next_billing"] = str(item["nextRenewalDate"])[:10]
                break
    elif isinstance(body, list):
        for item in body:
            if isinstance(item, dict) and item.get("nextRenewalDate"):
                out["next_billing"] = str(item["nextRenewalDate"])[:10]
                break
    return out


def plan_from_capture(capture):
    """Plan tier from streams, falling back to sku/name, then to the
    cr_premium benefit. Returns "FREE" when nothing says premium."""
    streams = (capture or {}).get("streams")
    if streams is not None and str(streams) in PLAN_MAP:
        return PLAN_MAP[str(streams)]
    hay = "%s %s %s" % (capture.get("plan_sku") or "",
                        capture.get("plan_name") or "",
                        capture.get("plan_detail") or "")
    hay = hay.lower()
    if "ultimate" in hay:
        return "ULTIMATE FAN"
    if "mega" in hay:
        return "MEGA FAN"
    if "fanpack" in hay or "fan_pack" in hay or " fan " in hay:
        return "FAN"
    if "cr_premium" in (capture.get("benefits") or []):
        return "PREMIUM"
    return "FREE"


def auto_renew_from_capture(capture):
    """Auto-renew status from the product itself.

    is_cancelled=false + a monthly cycle means it renews monthly
    unless cancelled; is_cancelled=true means it will not renew.
    Returns None when the product says nothing.
    """
    cancelled = (capture or {}).get("is_cancelled")
    cycle = (capture or {}).get("cycle_duration") or ""
    if cancelled is True:
        return "OFF (cancelled)"
    if cancelled is False:
        if cycle == "P1M":
            return "ON (monthly, renews unless cancelled)"
        if cycle:
            return "ON (cycle %s, renews unless cancelled)" % cycle
        return "ON (renews unless cancelled)"
    return None


def fetch_crunchy_capture(cookies, http_fn=None):
    """Full capture: token + me/profile, then products/benefits/
    subs-detail/subs-v4 in parallel.

    Returns (capture, token_info, me_resp). me is the liveness gate
    (its 200 body is parsed); the other calls are best-effort — a
    403/404 there leaves the field empty instead of failing the
    check. The access token is returned in token_info for the
    activation call only and must be treated as transient.
    """
    capture = crunchy_capture(cookies)
    http = http_fn or _default_http
    tok = exchange_token(cookies, http_fn=http)
    if not tok.get("ok"):
        capture["status"] = None
        return capture, tok, {"status": None, "json": None, "text": "",
                              "error": tok.get("detail")}
    token = tok["token"]
    headers = _api_headers(token, cookies)
    me_resp = http("GET", me_url(), headers=headers, cookies=cookies)
    prof_resp = http("GET", profile_url(), headers=headers,
                     cookies=cookies)
    if me_resp.get("status") == 200:
        capture.update(_parse_me(me_resp.get("json") or {}))
    if prof_resp.get("status") == 200:
        capture.update(_parse_profile(prof_resp.get("json") or {}))
    ext = capture.get("external_id")
    pid = tok.get("profile_id")
    calls = {}
    if ext:
        calls["products"] = products_url(ext)
        calls["benefits"] = benefits_url(ext)
        calls["subs"] = subs_detail_url(ext)
    if pid:
        calls["subs_v4"] = subs_v4_url(pid)
    results = {}
    if calls:
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=len(calls)) as pool:
            futs = {pool.submit(http, "GET", url, headers=headers,
                                cookies=cookies): key
                    for key, url in calls.items()}
            for fut in concurrent.futures.as_completed(futs):
                try:
                    results[futs[fut]] = fut.result()
                except Exception:
                    results[futs[fut]] = {"status": None, "json": None,
                                          "text": "", "error": "failed"}
    prod = results.get("products") or {}
    if prod.get("status") == 200:
        capture.update(_parse_products(prod.get("json") or {}))
    ben = results.get("benefits") or {}
    if ben.get("status") == 200:
        capture.update(_parse_benefits(ben.get("json") or {}))
    subs = results.get("subs") or {}
    if subs.get("status") == 200:
        capture.update(_parse_subs_detail(subs.get("json") or {}))
    v4 = results.get("subs_v4") or {}
    if v4.get("status") == 200:
        capture.update(_parse_subs_v4(v4.get("json") or {}))
    capture["plan"] = plan_from_capture(capture)
    capture["auto_renew"] = auto_renew_from_capture(capture)
    if capture.get("plan") and capture["plan"] != "FREE":
        capture["subscription"] = "%s%s" % (
            capture["plan"],
            (" (%s)" % capture["cycle_duration"])
            if capture.get("cycle_duration") else "")
    if capture.get("email"):
        capture["status"] = "logged-in session"
    return capture, tok, me_resp


def check_crunchy_session(cookies, http_fn=None):
    """Is this Crunchyroll session usable by the API?

    Token exchange + full capture. Returns {"alive", "detail",
    "capture", "token"} — token is the transient access token for
    the activation call (None when the session is dead). A cookie
    the exchange rejects is NOT alive: it can never link a TV.
    """
    try:
        capture, tok, me_resp = fetch_crunchy_capture(
            cookies, http_fn=http_fn)
    except Exception as exc:  # noqa: BLE001
        return {"alive": False,
                "detail": "session check failed: %s"
                          % type(exc).__name__,
                "capture": crunchy_capture(cookies), "token": None}
    if not tok.get("ok"):
        return {"alive": False, "detail": tok.get("detail") or "no token",
                "capture": capture, "token": None}
    if me_resp.get("error"):
        return {"alive": False,
                "detail": "session check failed: %s" % me_resp["error"],
                "capture": capture, "token": None}
    if me_resp.get("status") == 200:
        return {"alive": True, "detail": "session alive",
                "capture": capture, "token": tok.get("token")}
    return {"alive": False,
            "detail": "session check returned HTTP %s"
                      % me_resp.get("status"),
            "capture": capture, "token": None}


# ---------------------------------------------------------------- activate
def classify_activate(resp):
    """Verdict for one POST /auth/v1/device call.

    Returns (verdict, detail) with verdict in {"success",
    "invalid_code", "failed"}. Success is ONLY HTTP 200. The error
    body code decides the rest; a code the TV already consumed (or
    that expired) comes back as user_code_activation_failure.
    """
    if resp.get("error"):
        return "failed", "request failed: %s" % resp["error"]
    status = resp.get("status")
    body = resp.get("json") or {}
    code = body.get("code") or "" if isinstance(body, dict) else ""
    if status == 200:
        return "success", "TV linked"
    if "user_code_activation_failure" in code or "forbidden" in code:
        return ("invalid_code",
                "code invalid or expired (%s)" % code)
    if "not_found" in code:
        return "invalid_code", "code not found (%s)" % code
    if "data_validation_error" in code:
        return ("failed",
                "code rejected as malformed (%s) — check every "
                "character against the TV screen" % code)
    if code:
        return "failed", "activation failed (%s)" % code
    return "failed", "activation failed (HTTP %s)" % status


def try_one_account(cookies, code, http_fn=None):
    """Try the TV code on ONE Crunchyroll account.

    Returns {"ok", "verdict", "detail", "account"} where account is
    the capture dict. Flow: session check first — a dead cookie is
    reported, not retried, and the code is never sent on it — then
    POST /auth/v1/device. Success ONLY on HTTP 200. ``http_fn`` is
    injectable for tests (default: real HTTP).
    """
    http = http_fn or _default_http
    session = check_crunchy_session(cookies, http_fn=http)
    account = dict(session.get("capture") or {})
    if not session.get("alive"):
        detail = session.get("detail") or "session dead"
        verdict = ("bad_cookie"
                   if any(w in detail.lower()
                          for w in ("expired", "invalid", "missing"))
                   else "failed")
        return {"ok": False, "verdict": verdict, "detail": detail,
                "account": account}
    token = session.get("token")
    try:
        resp = http("POST", DEVICE_URL,
                    headers=_api_headers(token, cookies),
                    data={"user_code": code}, cookies=cookies,
                    is_json=True)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "verdict": "failed",
                "detail": "activation failed: %s"
                          % type(exc).__name__,
                "account": account}
    verdict, detail = classify_activate(resp)
    return {"ok": verdict == "success", "verdict": verdict,
            "detail": detail, "account": account}


def try_crunchytv_login(code, accounts, progress_cb=None, attempt_fn=None,
                        max_accounts=MAX_ACCOUNTS_PER_CODE):
    """Try the TV code on the loaded Crunchyroll accounts, one by one.

    ``accounts`` is a list of {"cookies": {...}, "capture": {...}}.
    Stops at the first success — the code is consumed by it.
    ``progress_cb`` is called as ``progress_cb(tried, total, label)``
    before each attempt. ``attempt_fn`` is the per-account try
    (default: try_one_account); injectable so tests can use a fake.

    Returns {"ok", "verdict", "account", "tried", "total",
    "last_detail"} where verdict is "success" | "invalid_code" |
    "bad_cookie" | "failed" | "no_accounts".
    """
    accounts = list(accounts or [])[:max_accounts]
    total = len(accounts)
    if total == 0:
        return {"ok": False, "verdict": "no_accounts", "account": None,
                "tried": 0, "total": 0,
                "last_detail": "no valid accounts loaded"}
    attempt = attempt_fn or try_one_account
    tried = 0
    last_detail = ""
    saw_invalid = 0
    saw_bad_cookie = 0
    for acc in accounts:
        tried += 1
        capture = acc.get("capture") or {}
        label = (capture.get("email") or capture.get("account_id")
                 or "account %d" % tried)
        if progress_cb is not None:
            try:
                progress_cb(tried, total, label)
            except Exception:
                pass
        res = attempt(acc.get("cookies") or {}, code)
        last_detail = res.get("detail") or ""
        if res.get("ok"):
            merged = dict(capture or {})
            merged.update(res.get("account") or {})
            return {"ok": True, "verdict": "success",
                    "account": merged,
                    "tried": tried, "total": total,
                    "last_detail": last_detail}
        if res.get("verdict") == "invalid_code":
            saw_invalid += 1
        elif res.get("verdict") == "bad_cookie":
            saw_bad_cookie += 1
    if saw_invalid == tried:
        verdict = "invalid_code"
    elif saw_bad_cookie == tried:
        verdict = "bad_cookie"
    else:
        verdict = "failed"
    return {"ok": False, "verdict": verdict, "account": None,
            "tried": tried, "total": total,
            "last_detail": last_detail}


# ---------------------------------------------------------------- format
def _fmt(value, default="—"):
    if value is None or value == "":
        return default
    return str(value).encode("utf-8", errors="replace").decode("utf-8")


def format_crunchy_progress(tried, total, label):
    """Progress text for the Crunchyroll TV login (edited in place,
    HTML). Animated bar + percentage, a spinner frame that changes
    with ``tried``, and the account being tried."""
    return ("<b>%s Crunchyroll TV Login</b>\n"
            "%s\n"
            "%s Trying account %d/%d\n"
            "👤 %s"
            % (uiformat.pe("fire", "📺"),
               uiformat.progress_bar(tried, total),
               uiformat.spinner(tried), tried, total,
               uiformat.safe(label)))


def format_crunchy_success(account, tried):
    """Success reply: which account linked the TV, full capture (HTML).

    Every field the account exposes, "—" for anything not exposed.
    The raw cookie/token is NEVER printed here. Next billing stays
    "—" when the API exposes none: subs v4 returns 403 and the
    subs-detail renewal date is the zero date — that is the API's
    answer, not a missing fetch. Payment stays "—" for the same
    reason: both payment-methods routes return 404, and the
    subscription is billed via iTunes, so no card is on file with
    Crunchyroll at all.
    """
    account = account or {}
    benefits = account.get("benefits") or []
    rows = [
        ("Email", _fmt(account.get("email"))),
        ("Profile", _fmt(account.get("profile_name"))),
        ("Profile Type", _fmt(account.get("profile_type"))),
        ("Plan", _fmt(account.get("plan"))),
        ("Plan SKU", _fmt(account.get("plan_sku"))),
        ("Plan Detail", _fmt(account.get("plan_detail"))),
        ("Streams", _fmt(account.get("streams"))),
        ("Country", _fmt(account.get("country"))),
        ("Subscription", _fmt(account.get("subscription"))),
        ("Account ID", _fmt(account.get("account_id"))),
        ("External ID", _fmt(account.get("external_id"))),
        ("Status", _fmt(account.get("status"))),
        ("Email Verified", _fmt(account.get("email_verified"))),
        ("Phone", _fmt(account.get("phone"))),
        ("Member Since", _fmt(account.get("member_since"))),
        ("Effective Date", _fmt(account.get("effective_date"))),
        ("Next Billing", _fmt(account.get("next_billing"))),
        ("Auto-Renew", _fmt(account.get("auto_renew"))),
        ("Payment", _payment_line(account)),
        ("Maturity Rating", _fmt(account.get("maturity_rating"))),
    ]
    if benefits:
        rows.append(("Benefits (%d)" % len(benefits),
                     ", ".join(benefits)))
    footer = None
    if not account.get("next_billing"):
        footer = ("ℹ️ Crunchyroll doesn't expose the next renewal "
                  "date via its API (the subscriptions endpoint "
                  "returns 403) — the plan renews monthly unless "
                  "cancelled, so no date is shown rather than an "
                  "invented one.\n"
                  "Tried %d account(s) — this one worked." % tried)
    else:
        footer = "Tried %d account(s) — this one worked." % tried
    return uiformat.capture_card(
        "Crunchyroll TV logged in!",
        [{"header": "Account", "rows": rows,
          "slot": "user", "fallback": "👤"}],
        footer=footer, title_slot="crunchy", title_fallback="🔥")


def _payment_line(account):
    """Payment line: last-4 when the API exposes one (it does not),
    else the billing source. Never invents card details."""
    pay = account.get("payment") or {}
    last4 = pay.get("last4")
    if last4:
        return "%s %s •••• %s" % (
            _fmt(pay.get("type")), _fmt(pay.get("method"), ""), _fmt(last4))
    source = account.get("payment_source")
    if source:
        return "— (billed via %s, no card on file with Crunchyroll)" % source
    return "—"


def format_crunchy_failure(verdict, tried, total, detail):
    """Failure reply: what went wrong and what to do next (HTML)."""
    if verdict == "invalid_code":
        return (
            "<b>%s Crunchyroll TV login failed — code invalid or "
            "expired.</b>\n\n"
            "Crunchyroll rejected the code on all %d account(s) tried.\n"
            "The code changes every minute or so — get a fresh code\n"
            "from the TV and send it here right away."
            % (uiformat.pe("error", "❌"), tried))
    if verdict == "bad_cookie":
        return (
            "<b>%s Crunchyroll TV login failed — session expired.</b>\n\n"
            "%s\n"
            "Re-export a FRESH Crunchyroll session from your browser\n"
            "and send the file again."
            % (uiformat.pe("error", "❌"),
               detail or "etp_rt invalid"))
    if verdict == "no_accounts":
        return (
            "<b>%s No valid Crunchyroll accounts loaded.</b>\n\n"
            "Send a Crunchyroll cookie file first (/crunchytv) so I\n"
            "have a live account to try, then send the 6-character\n"
            "code from the TV."
            % uiformat.pe("error", "❌"))
    return (
        "<b>%s Crunchyroll TV login failed.</b>\n\n"
        "Tried %d/%d account(s): %s\n\n"
        "Try again with a fresh code from the TV."
        % (uiformat.pe("error", "❌"), tried, total,
           detail or "no success signal"))
