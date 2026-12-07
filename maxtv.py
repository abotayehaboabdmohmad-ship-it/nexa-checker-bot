"""Max (HBO Max) TV login for the checker bot (requests-only, no browser).

The user sends the 6-digit code from their TV; the bot tries the
loaded Max accounts one by one until one links the TV.

Technique — from the user's own script HBOMaxTV.py (read, NOT run
as-is: it picks a random cookie file, deletes expired files, and
prompts interactively; only its endpoints/headers/flow are used
here). Region hosts, from the `st` JWT `subdivision` claim
(amer/emea/latam/apac, default amer):
  - Validate + connect:
    https://default.any-{region}.prd.api.hbomax.com
      POST /authentication/linkDevice/validate {"linkingCode": code}
      POST /authentication/linkDevice/connect  {"linkingCode": code}
    Auth is `cookie: st=<token>` plus the disco headers
    (x-disco-client WEB:10:hbomax:7.4.0, x-disco-params with a fresh
    web_<16hex> clientId, x-disco-device-info as base64 JSON with a
    fresh uuid per run, x-device-info, x-wbd-ace, consent/language/
    timezone headers, sec-ch-ua + sec-fetch headers, origin
    https://auth.hbomax.com).
  - Session check + capture:
    https://default.beam-{region}.prd.api.hbomax.com/users/me
      GET with `cookie: st=<token>`, origin https://play.hbomax.com
    200 -> data.attributes.username (email) and
    verifiedHomeTerritory (country); firstName/lastName when present.

Verdicts:
  - validate 200/204 then connect 200/204 -> success.
  - validate 400 errors[].code invalid.code -> invalid_code,
    expired.code -> expired_code.
  - 400 invalid.token (users/me or validate) -> session_rejected:
    the session token is dead/rotated; the code was never evaluated.

Live evidence (2026-12-07, parent agent, user's own u_2.txt
export, code 477552): users/me 400 invalid.token, validate 400
invalid.token — and the FULL 37-cookie jar also 400 invalid.token.
So this export's token is dead/rotated and no live success is
possible with it; a dummy-code test through this code must expect
session_rejected (not invalid_code) and link nothing. A FRESH
export (live storage token) is what unblocks a real link.

Cookie/token VALUES are never printed, logged, or stored; only
cookie names and token-claim metadata (logged-in?, region) are used
for the capture.
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import re
import uuid
from datetime import datetime, timezone

import requests

import proxyconf  # noqa: E402  (central proxy config + fallback)

import uiformat

TV_TIMEOUT = 30
# A Max TV code lives ~15 min; at ~5-10s per attempt the first
# accounts are the ones that matter.
MAX_ACCOUNTS_PER_CODE = 30

_CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")

REGIONS = ("amer", "emea", "latam", "apac")
DEFAULT_REGION = "amer"

# x-wbd-ace as captured in the reference script (a fixed value from
# its own session capture). Included verbatim because the verified
# live calls used exactly this header set and reached the API
# (structured 400s, not 403s); if Max ever starts rejecting the
# link calls outright, this is the first header to re-capture.
X_WBD_ACE = "MjAyNi0wNi0xMVQxOTowNzo1M1p8VVMtQ0F8U0x8MVlOTg=="
DISCO_CLIENT = "WEB:10:hbomax:7.4.0"
DEVICE_INFO = "hbomax/7.4.0 (desktop/desktop; Windows/10; test/test)"
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36")


def extract_max_code(text):
    """The 6-digit Max TV code in a message, or None.

    Accepts "477552", "477-552", "477 552" and a code embedded in
    other text. A longer digit run (7+ digits, e.g. an 8-digit
    Netflix code) is not a Max code.
    """
    if not text:
        return None
    digits = re.sub(r"\D", "", text)
    if len(digits) == 6:
        return digits
    match = _CODE_RE.search(text)
    return match.group(1) if match else None


# ---------------------------------------------------------------- cookies
def parse_max_cookies_text(text):
    """Parse a Max cookie export (space-separated Netscape-ish).

    Lines are: domain flag path flag expiry name value (spaces or
    tabs). Quirks handled: one logical line split across two physical
    lines (domain broken mid-word), literal "\\_" escapes for "_",
    blank lines, and the Netscape header/comment lines
    ("# Netscape HTTP Cookie File" and any other "#" line) — those
    must be skipped, otherwise the header merges with the first
    cookie line and corrupts it so no `st` is found. Lines starting
    "#HttpOnly_" are real cookie lines, not comments, and are kept.
    Returns {name: value}. Values are returned for the caller's
    session only — callers must never print them.
    """
    raw_lines = (text or "").splitlines()
    logical = []
    buf = ""
    for line in raw_lines:
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        if line.startswith("#") and not line.startswith("#HttpOnly_"):
            continue
        if not buf:
            buf = line
        elif buf.endswith("."):
            # Split mid-domain (".hbomax." + "com ..."): join tight.
            buf = buf + line
        else:
            buf = buf + " " + line
        if len(buf.split()) >= 7:
            logical.append(buf)
            buf = ""
    if buf:
        logical.append(buf)
    cookies = {}
    for rec in logical:
        parts = rec.split(None, 6)
        if len(parts) < 7:
            continue
        name = parts[5].replace("\\_", "_")
        value = parts[6].strip()
        if name and value:
            cookies[name] = value
    return cookies


def parse_max_cookies_bytes(data):
    """Parse uploaded bytes (txt) into {name: value}."""
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    return parse_max_cookies_text(text)


def _token_claims(cookies):
    """Metadata of the `st` session JWT (claims only, no values).

    Returns {} when there is no decodable token. Only claim names
    and coarse facts are kept — never the token itself.
    """
    st = (cookies or {}).get("st") or ""
    parts = st.split(".")
    if len(parts) != 3:
        return {}
    try:
        seg = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(seg))
    except Exception:
        return {}
    if not isinstance(payload, dict):
        return {}
    return {
        "anonymous": payload.get("anonymous"),
        "token_type": payload.get("type"),
        "subdivision": payload.get("subdivision"),
        "scope": payload.get("scope"),
    }


def region_from_cookies(cookies):
    """API region for this session, from the `st` JWT subdivision.

    The claim reads like "beam_amer" — the region is the suffix.
    Defaults to "amer" when there is no usable token.
    """
    sub = str((_token_claims(cookies).get("subdivision") or ""))
    for region in REGIONS:
        if region in sub:
            return region
    return DEFAULT_REGION


def _user_id_from_cookie_names(cookies):
    """Account/user id embedded in a cookie NAME (not a value).

    The export carries ab.storage.userId.<uuid> — the uuid in the
    name is the account's user id. Returns "" when absent.
    """
    for name in (cookies or {}):
        if name.startswith("ab.storage.userId."):
            return name[len("ab.storage.userId."):]
    return ""


def max_capture(cookies):
    """Full capture available WITHOUT the Max API.

    The API needs a live token; when it rejects the session, this
    is everything the export itself exposes. Fields the API would
    add (email, name, profiles, plan, ...) are "—" here and are
    filled in only by a successful users/me check.
    """
    claims = _token_claims(cookies)
    return {
        "email": None,
        "full_name": None,
        "profiles": [],
        "plan": None,
        "plan_detail": None,
        "country": None,
        "subscription": None,
        "account_id": _user_id_from_cookie_names(cookies) or None,
        "status": ("logged-in session"
                   if claims.get("anonymous") is False else None),
        "member_since": None,
        "next_billing": None,
        "payment": {},
        "devices": [],
        "region": region_from_cookies(cookies),
        "token_type": claims.get("token_type"),
        "has_session_token": bool((cookies or {}).get("st")),
        "last_login": None,
        "account_type": None,
        "email_validation": None,
        "migrated_from": None,
        "migration_status": None,
        "current_location": None,
        "tokens_count": None,
        "packages": [],
        "products": [],
    }


# ---------------------------------------------------------------- URLs
def validate_url(region):
    return ("https://default.any-%s.prd.api.hbomax.com"
            "/authentication/linkDevice/validate" % region)


def connect_url(region):
    return ("https://default.any-%s.prd.api.hbomax.com"
            "/authentication/linkDevice/connect" % region)


def users_me_url(region):
    return ("https://default.beam-%s.prd.api.hbomax.com"
            "/users/me" % region)


def profiles_url(region):
    return ("https://default.beam-%s.prd.api.hbomax.com"
            "/users/me/profiles" % region)


def devices_url(region):
    return ("https://default.beam-%s.prd.api.hbomax.com"
            "/users/me/devices" % region)


# ---------------------------------------------------------------- HTTP
def _device_info_b64():
    """Base64 device-info JSON, fresh device uuid per run."""
    info = {
        "deviceId": str(uuid.uuid4()),
        "deviceName": "Chrome",
        "deviceModel": "Windows",
        "deviceType": "BROWSER",
        "osVersion": "10.0.0",
        "appVersion": "7.4.0",
        "manufacturer": "Google",
        "screenWidth": 1920,
        "screenHeight": 1080,
        "language": "en-US",
        "timezone": "America/New_York",
    }
    return base64.b64encode(json.dumps(info).encode()).decode()


def _link_headers(token):
    """Headers for validate/connect (auth.hbomax.com origin)."""
    client_id = "web_%s" % uuid.uuid4().hex[:16]
    return {
        "accept": "*/*",
        "content-type": "application/json",
        "cookie": "st=%s" % token,
        "origin": "https://auth.hbomax.com",
        "referer": "https://auth.hbomax.com/",
        "user-agent": USER_AGENT,
        "x-disco-client": DISCO_CLIENT,
        "x-disco-params": ("realm=bolt,bid=beam,features=ar,clientId=%s"
                           % client_id),
        "x-disco-device-info": _device_info_b64(),
        "x-device-info": DEVICE_INFO,
        "x-wbd-ace": X_WBD_ACE,
        "x-wbd-device-consent": "gpc=0",
        "x-wbd-preferred-language": "en-US,en",
        "x-wbd-time-zone": "Asia/Calcutta",
        "sec-ch-ua": ('"Not_A Brand";v="8", "Chromium";v="120", '
                      '"Google Chrome";v="120"'),
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-site",
    }


def _users_me_headers(token):
    """Headers for GET users/me (play.hbomax.com origin)."""
    return {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9",
        "content-type": "application/json",
        "cookie": "st=%s" % token,
        "origin": "https://play.hbomax.com",
        "referer": "https://play.hbomax.com/",
        "user-agent": USER_AGENT,
        "x-disco-client": DISCO_CLIENT,
        "x-disco-params": "realm=bolt,bid=beam,features=ar",
        "x-device-info": DEVICE_INFO,
    }


def _headers_for(token, url):
    """Right header set per call: users/me vs link endpoints."""
    if "/users/me" in url:
        return _users_me_headers(token)
    return _link_headers(token)


def _default_request(cookies, method, url, payload):
    """One Max API call. Returns {"status", "json"|None, "text",
    "error"|None}. ``url`` is the full region URL; the header set
    follows it (users/me vs validate/connect)."""
    token = (cookies or {}).get("st") or ""
    try:
        session = proxyconf.make_session()
        resp = session.request(method, url,
                               headers=_headers_for(token, url),
                               json=payload, timeout=TV_TIMEOUT)
    except Exception as exc:  # noqa: BLE001 - never crash the loop
        return {"status": None, "json": None, "text": "",
                "error": type(exc).__name__}
    data = None
    ctype = resp.headers.get("Content-Type", "")
    if "json" in ctype:
        try:
            data = resp.json()
        except Exception:
            data = None
    return {"status": resp.status_code, "json": data,
            "text": resp.text or "", "error": None}


def _api_error_code(resp):
    """First error code in a Max error body, e.g. "invalid.token"."""
    body = (resp or {}).get("json") or {}
    errors = body.get("errors") or []
    if errors and isinstance(errors[0], dict):
        return errors[0].get("code") or ""
    return body.get("code") or ""


def _parse_users_me(body):
    """Capture fields from a GET users/me 200 body.

    data.attributes.username is the email (the reference script
    appends @hbomax.com when the username carries no "@");
    verifiedHomeTerritory is the country; firstName/lastName make
    the full name when present; data.id is the account id. Also
    picks up last login, migration (this account migrated from
    BluTV), account type and email-validation status — all fields
    the API actually exposes. Plan/subscription/payment are NOT
    in this body: packages/products are empty lists here, and every
    subscription/payment endpoint returns 404, so those stay "—".
    """
    out = {}
    data = (body or {}).get("data") or {}
    attrs = data.get("attributes") or {}
    username = attrs.get("username")
    if username:
        out["email"] = (username if "@" in str(username)
                        else "%s@hbomax.com" % username)
    country = attrs.get("verifiedHomeTerritory")
    if country:
        out["country"] = country
    first = (attrs.get("firstName") or "").strip()
    last = (attrs.get("lastName") or "").strip()
    full = " ".join(p for p in (first, last) if p)
    if full:
        out["full_name"] = full
    if data.get("id"):
        out["account_id"] = data["id"]
    if attrs.get("lastLoginTime"):
        out["last_login"] = attrs["lastLoginTime"]
    if attrs.get("accountType"):
        out["account_type"] = attrs["accountType"]
    if attrs.get("emailValidationStatus"):
        out["email_validation"] = attrs["emailValidationStatus"]
    if attrs.get("migratedFromTenant"):
        out["migrated_from"] = "%s/%s" % (
            attrs.get("migratedFromTenant"),
            attrs.get("migratedFromTerritory") or "")
    if attrs.get("migrationStatus"):
        out["migration_status"] = attrs["migrationStatus"]
    if attrs.get("currentLocationTerritory"):
        out["current_location"] = attrs["currentLocationTerritory"]
    if isinstance(attrs.get("tokensCount"), int):
        out["tokens_count"] = attrs["tokensCount"]
    if isinstance(attrs.get("packages"), list):
        out["packages"] = attrs["packages"]
    if isinstance(attrs.get("products"), list):
        out["products"] = attrs["products"]
    return out


def _parse_profiles(body):
    """Profile list from GET users/me/profiles 200 body.

    Returns [{"name", "kids", "default", "language"}]. The profile
    name is what the user sees on the TV ("Profilim", "Çocuk");
    kids profiles carry a childRating / isDefaultKids marker.
    """
    out = []
    for item in ((body or {}).get("data") or []):
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes") or {}
        name = (attrs.get("profileName") or "").strip()
        if not name:
            continue
        rels = item.get("relationships") or {}
        kids = bool(attrs.get("ageRestricted") or attrs.get("isDefaultKids")
                    or "childRating" in rels)
        langs = attrs.get("preferredLanguageTags") or []
        out.append({
            "name": name,
            "kids": kids,
            "default": bool(attrs.get("isDefault")),
            "language": langs[0] if langs else None,
        })
    return out


def _ms_to_date(ms):
    """Epoch-ms (Max device `updated`) -> "YYYY-MM-DD", or None."""
    try:
        return datetime.fromtimestamp(int(ms) / 1000,
                                      tz=timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return None


def _parse_devices(body):
    """Device list from GET users/me/devices 200 body.

    Returns [{"name", "make", "model", "platform", "os",
    "last_seen"}] where name is "Make Model" (e.g. "Samsung
    SP-LFF3CLAXXTK", "Sony PlayStation 5") and last_seen is the
    device's `updated` epoch-ms as a date.
    """
    out = []
    for item in ((body or {}).get("data") or []):
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes") or {}
        make = (attrs.get("make") or "").strip()
        model = (attrs.get("model") or "").strip()
        if make and make.lower() == model.lower():
            # WEB devices report make=model="desktop" — show once.
            name = make[:1].upper() + make[1:] if make else "device"
        else:
            name = " ".join(p for p in (make, model) if p)
        if not name:
            name = (attrs.get("platform") or "").strip() or "device"
        os_name = attrs.get("osName") or ""
        os_ver = attrs.get("osVersion") or ""
        os_full = " ".join(p for p in (str(os_name), str(os_ver)) if p)
        out.append({
            "name": name,
            "make": make or None,
            "model": model or None,
            "platform": attrs.get("platform") or None,
            "os": os_full or None,
            "last_seen": _ms_to_date(attrs.get("updated")),
        })
    return out


def fetch_max_capture(cookies, request_fn=None):
    """Full capture: users/me + profiles + devices, in parallel.

    users/me is the liveness gate (its 200 body is parsed by
    _parse_users_me); profiles/devices are best-effort — a failure
    there leaves an empty list instead of failing the check.
    Returns (capture, users_me_resp) where capture is max_capture()
    overlaid with everything the three calls exposed.
    """
    capture = max_capture(cookies)
    req = request_fn or _default_request
    region = region_from_cookies(cookies)
    calls = {
        "me": (cookies, "GET", users_me_url(region), None),
        "profiles": (cookies, "GET", profiles_url(region), None),
        "devices": (cookies, "GET", devices_url(region), None),
    }
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futs = {pool.submit(req, *args): key
                for key, args in calls.items()}
        for fut in concurrent.futures.as_completed(futs):
            try:
                results[futs[fut]] = fut.result()
            except Exception:
                results[futs[fut]] = {"status": None, "json": None,
                                      "text": "", "error": "failed"}
    me = results.get("me") or {}
    if me.get("status") == 200:
        capture.update(_parse_users_me(me.get("json") or {}))
    prof = results.get("profiles") or {}
    if prof.get("status") == 200:
        capture["profiles"] = _parse_profiles(prof.get("json") or {})
    dev = results.get("devices") or {}
    if dev.get("status") == 200:
        capture["devices"] = _parse_devices(dev.get("json") or {})
    return capture, me


def check_max_session(cookies, request_fn=None):
    """Is this Max session usable by the API?

    GET users/me on the session's region host, plus profiles and
    devices in parallel for the full capture (fetch_max_capture).
    Returns {"alive", "detail", "capture"} — capture is max_capture()
    overlaid with the users/me + profiles + devices fields on
    success. A token the API rejects is NOT alive: it can never
    link a TV.
    """
    req = request_fn or _default_request
    try:
        capture, resp = fetch_max_capture(cookies, request_fn=req)
    except Exception as exc:  # noqa: BLE001
        return {"alive": False, "detail": "session check failed: %s"
                % type(exc).__name__, "capture": max_capture(cookies)}
    if resp.get("error"):
        return {"alive": False, "detail": "session check failed: %s"
                % resp["error"], "capture": capture}
    status = resp.get("status")
    if status == 200:
        if capture.get("email"):
            capture["status"] = "logged-in session"
        return {"alive": True, "detail": "session alive",
                "capture": capture}
    code = _api_error_code(resp)
    if code == "invalid.token":
        return {"alive": False,
                "detail": "session token rejected by Max "
                          "(invalid.token) — re-export a fresh session",
                "capture": capture}
    return {"alive": False,
            "detail": "session check returned HTTP %s%s"
                      % (status, (" (%s)" % code) if code else ""),
            "capture": capture}


def classify_validate(resp):
    """Verdict for one linkDevice/validate call.

    Returns (verdict, detail, data) with verdict in
    {"success", "invalid_code", "expired_code", "session_rejected",
    "failed"}. "success" here means ONLY "validate accepted the code"
    — the caller must still call connect.
    """
    if resp.get("error"):
        return "failed", "request failed: %s" % resp["error"], None
    status = resp.get("status")
    body = resp.get("json") or {}
    if status in (200, 204) and isinstance(body, dict) \
            and not body.get("errors"):
        data = body.get("data")
        return "success", "code accepted", data
    code = _api_error_code(resp)
    if code == "invalid.token":
        return ("session_rejected",
                "session token rejected by Max (invalid.token)", None)
    if code == "invalid.code":
        return "invalid_code", "code invalid (invalid.code)", None
    if code == "expired.code":
        return "expired_code", "code expired (expired.code)", None
    if status in (400, 404) and code:
        low = code.lower()
        if "expired" in low:
            return "expired_code", "code expired (%s)" % code, None
        if any(w in low for w in ("invalid", "code", "linking")):
            return ("invalid_code",
                    "code invalid or expired (%s)" % code, None)
    if status == 404:
        return ("failed",
                "Max did not serve the validate route (HTTP 404) — "
                "the session is not authenticated", None)
    if code:
        return ("failed", "validate failed (%s)" % code, None)
    return ("failed", "validate failed (HTTP %s)" % status, None)


def try_one_account(cookies, code, request_fn=None):
    """Try the TV code on ONE Max account.

    Returns {"ok", "verdict", "detail", "account"} where account is
    the capture dict. Flow: users/me session check first — a
    rejected session is reported, not retried — then validate the
    code, then connect. Success ONLY when validate AND connect both
    return 200/204 without errors. ``request_fn`` is injectable
    for tests (default: real HTTP).
    """
    req = request_fn or _default_request
    region = region_from_cookies(cookies)
    session = check_max_session(cookies, request_fn=req)
    account = dict(session.get("capture") or {})
    if not session.get("alive"):
        verdict = ("session_rejected"
                   if "invalid.token" in (session.get("detail") or "")
                   else "failed")
        return {"ok": False, "verdict": verdict,
                "detail": session.get("detail") or "session dead",
                "account": account}
    try:
        resp = req(cookies, "POST", validate_url(region),
                   {"linkingCode": code})
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "verdict": "failed",
                "detail": "validate failed: %s" % type(exc).__name__,
                "account": account}
    verdict, detail, _data = classify_validate(resp)
    if verdict != "success":
        return {"ok": False, "verdict": verdict, "detail": detail,
                "account": account}
    try:
        done = req(cookies, "POST", connect_url(region),
                   {"linkingCode": code})
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "verdict": "failed",
                "detail": "connect failed: %s" % type(exc).__name__,
                "account": account}
    if done.get("error"):
        return {"ok": False, "verdict": "failed",
                "detail": "connect failed: %s" % done["error"],
                "account": account}
    if done.get("status") in (200, 204) and not (
            (done.get("json") or {}).get("errors")):
        return {"ok": True, "verdict": "success",
                "detail": "TV linked", "account": account}
    code2 = _api_error_code(done)
    if code2 == "invalid.token":
        return {"ok": False, "verdict": "session_rejected",
                "detail": "session token rejected by Max "
                          "(invalid.token)", "account": account}
    return {"ok": False, "verdict": "failed",
            "detail": "connect failed (HTTP %s%s)"
                      % (done.get("status"),
                         (" (%s)" % code2) if code2 else ""),
            "account": account}


def try_maxtv_login(code, accounts, progress_cb=None, attempt_fn=None,
                    max_accounts=MAX_ACCOUNTS_PER_CODE):
    """Try the TV code on the loaded Max accounts, one by one.

    ``accounts`` is a list of {"cookies": {...}, "capture": {...}}.
    Stops at the first success — the code is consumed by it.
    ``progress_cb`` is called as ``progress_cb(tried, total, label)``
    before each attempt. ``attempt_fn`` is the per-account try
    (default: try_one_account); injectable so tests can use a fake.

    Returns {"ok", "verdict", "account", "tried", "total",
    "last_detail"} where verdict is "success" | "invalid_code" |
    "expired_code" | "session_rejected" | "failed" | "no_accounts".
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
    saw_expired = 0
    saw_rejected = 0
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
        elif res.get("verdict") == "expired_code":
            saw_expired += 1
        elif res.get("verdict") == "session_rejected":
            saw_rejected += 1
    if saw_invalid == tried:
        verdict = "invalid_code"
    elif saw_expired == tried:
        verdict = "expired_code"
    elif saw_rejected == tried:
        verdict = "session_rejected"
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


def format_maxtv_progress(tried, total, label):
    """Progress text for the Max TV login (edited in place, HTML).

    Animated bar + percentage, a spinner frame that changes with
    ``tried``, and the account being tried.
    """
    return ("<b>%s Max TV Login</b>\n"
            "%s\n"
            "%s Trying account %d/%d\n"
            "👤 %s"
            % (uiformat.pe("star", "📺"),
               uiformat.progress_bar(tried, total),
               uiformat.spinner(tried), tried, total,
               uiformat.safe(label)))


def _fmt_profile(profile):
    """One profile as shown: "Profilim (adult, tr-TR)" / "Çocuk (kids)"."""
    if isinstance(profile, dict):
        name = profile.get("name") or "—"
        kind = "kids" if profile.get("kids") else "adult"
        lang = profile.get("language")
        extra = ", %s" % lang if lang else ""
        return "%s (%s%s)" % (name, kind, extra)
    return str(profile)


def _fmt_device(device):
    """One device as shown: "Samsung SP-LFF3CLAXXTK (SAMSUNGTV,
    Tizen 8.0, last seen 2026-10-28)"."""
    if isinstance(device, dict):
        name = device.get("name") or "device"
        bits = [b for b in (device.get("platform"), device.get("os"))
                if b]
        detail = ", ".join(bits)
        seen = device.get("last_seen")
        if seen:
            detail = ("%s, last seen %s" % (detail, seen)
                      if detail else "last seen %s" % seen)
        return "%s (%s)" % (name, detail) if detail else name
    return str(device)


def format_maxtv_success(account, tried):
    """Success reply: which account linked the TV, full capture (HTML).

    Same spirit as a Netflix HIT block: every field the account
    exposes, "—" for anything not exposed. The raw cookie/token is
    NEVER printed here. Plan / subscription / payment stay "—" when
    Max exposes none: users/me packages/products are empty and
    every subscription/payment endpoint returns 404 on this
    account (migrated from BluTV) — that is the API's answer, not
    a missing fetch.
    """
    account = account or {}
    pay = account.get("payment") or {}
    devices = account.get("devices") or []
    profiles = account.get("profiles") or []
    rows = [
        ("Email", _fmt(account.get("email"))),
        ("Full Name", _fmt(account.get("full_name"))),
        ("Profiles", ", ".join(_fmt_profile(p) for p in profiles)
                     if profiles else "—"),
        ("Plan", _fmt(account.get("plan"))),
        ("Plan Detail", _fmt(account.get("plan_detail"))),
        ("Country", _fmt(account.get("country"))),
        ("Subscription", _fmt(account.get("subscription"))),
        ("Account ID", _fmt(account.get("account_id"))),
        ("Status", _fmt(account.get("status"))),
        ("Account Type", _fmt(account.get("account_type"))),
        ("Email Validation", _fmt(account.get("email_validation"))),
        ("Last Login", _fmt(account.get("last_login"))),
        ("Migrated From", _fmt(account.get("migrated_from"))),
        ("Current Location", _fmt(account.get("current_location"))),
        ("Member Since", _fmt(account.get("member_since"))),
        ("Next Billing", _fmt(account.get("next_billing"))),
        ("Payment", "%s %s •••• %s" % (
            _fmt(pay.get("type")), _fmt(pay.get("method"), ""),
            _fmt(pay.get("last4")))),
    ]
    if account.get("region"):
        rows.append(("Region", account.get("region")))
    sections = [{"header": "Account", "rows": rows,
                 "slot": "user", "fallback": "👤"}]
    if devices:
        sections.append({
            "header": "Devices (%d)" % len(devices),
            "bullets": [_fmt_device(dev) for dev in devices],
            "slot": "bolt", "fallback": "📺"})
    else:
        sections[-1]["rows"].append(("Devices", "—"))
    footer = None
    if not account.get("plan") and not account.get("subscription"):
        footer = ("ℹ️ No active Max subscription is exposed by the "
                  "API for this account (packages/products empty, "
                  "subscription endpoints 404) — it migrated from "
                  "BluTV, so the plan/payment fields stay —.\n"
                  "Tried %d account(s) — this one worked." % tried)
    else:
        footer = "Tried %d account(s) — this one worked." % tried
    return uiformat.capture_card(
        "Max TV logged in!", sections, footer=footer,
        title_slot="maxtv", title_fallback="⭐")


def format_maxtv_failure(verdict, tried, total, detail):
    """Failure reply: what went wrong and what to do next (HTML)."""
    if verdict == "invalid_code":
        return (
            "<b>%s Max TV login failed — code invalid or expired.</b>\n\n"
            "Max rejected the code on all %d account(s) tried.\n"
            "Get a fresh code from the TV (it changes every few\n"
            "minutes) and send it here."
            % (uiformat.pe("error", "❌"), tried))
    if verdict == "expired_code":
        return (
            "<b>%s Max TV login failed — code expired.</b>\n\n"
            "The code is dead on all %d account(s) tried.\n"
            "Get a fresh code from the TV and send it here."
            % (uiformat.pe("error", "❌"), tried))
    if verdict == "session_rejected":
        return (
            "<b>%s Max TV login failed — session rejected by Max.</b>\n\n"
            "Max refused the session token (%s).\n"
            "Re-export a FRESH Max session from your browser (the\n"
            "live token lives in the browser's storage — a stale\n"
            "cookie export is not enough) and send the file again."
            % (uiformat.pe("error", "❌"),
               detail or "invalid.token"))
    if verdict == "no_accounts":
        return (
            "<b>%s No valid Max accounts loaded.</b>\n\n"
            "Send a Max cookie file first (/maxtv) so I have a live\n"
            "account to try, then send the 6-digit code from the TV."
            % uiformat.pe("error", "❌"))
    return (
        "<b>%s Max TV login failed.</b>\n\n"
        "Tried %d/%d account(s): %s\n\n"
        "Try again with a fresh code from the TV."
        % (uiformat.pe("error", "❌"), tried, total,
           detail or "no success signal"))
