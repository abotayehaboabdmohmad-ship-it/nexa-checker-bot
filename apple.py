"""Apple TV+ session checker + TV (link.apple.com) login for @NexaLoginn_bot.

Requests only, no browser, no cloudscraper. An Apple TV+ web session
is recognised from the Apple ID session cookie ``myacinfo`` (on
.apple.com) and/or the MusicKit user token cookie ``media-user-token``
(on tv.apple.com / music.apple.com). The cookies travel as a Cookie
header only, and are NEVER printed, logged, or put in any capture
dict.

Real endpoints (all verified with cookie-less dummy probes
2026-12-07; live authed shapes are PROVISIONAL until the first real
session — the Apple TV pack is password-locked, see NOTES.md):

  - GET  https://amp-account.tv.apple.com/account/v2/data
         401 without a session:
         {"dialog": {"kind": "authorization", "message":
         "Sign-In Required", ...}}. With a valid session it returns
         the account object (name, email, Apple ID, storefront...).
  - GET  https://buy.itunes.apple.com/commerce/web/subscription
         401 without a session:
         {"status": -1, "errors": [{"code": "authentication"}]}.
         With a valid session it returns the subscription list
         (Apple TV+ plan / status / trial / renewal).
  - GET  https://buy.itunes.apple.com/account/paymentOptions
         401 with the same "Sign-In Required" dialog without a
         session. With a valid session it returns the payment
         methods (brand / last4 IF Apple exposes them there).
  - GET  https://amp-api.music.apple.com/v1/me/storefront
         401 without a media-user-token (even with a valid
         developer token). With a valid developer token AND a valid
         media-user-token it returns the user's storefront.
  - GET  https://amp-api.music.apple.com/v1/catalog/{sf}/charts
         200 with a valid developer token + Origin header — this
         proves the scraped developer token works.
  - POST https://buy.itunes.apple.com/commerce/account/subscription/offers/device
         {"linkCode": "XXXXXX"} — HTTP 200 + {"errorNumber": 3027,
         "errorMessageKey": "MZCommerce.NoAuthorization",
         "errorType": "Authentication", "status": -1} without a
         session: the endpoint + payload shape are proven, the
         error is auth-only. With a valid session + a dummy code
         the error should become an invalid-code error; with a
         valid session + a real TV code the device registers.
         (Found in link.apple.com's JS bundle: RegisterDeviceFpdi.)
  - POST https://amp-account.tv.apple.com/account/device-link/validate
         405 for a {"linkCode": ...} body — not the primary path.

Developer token: the Amp API needs ``Authorization: Bearer
<developerToken>`` where the token is Apple's own public MusicKit
token, scraped fresh from https://tv.apple.com/ HTML
(``developerToken":"eyJ..."``). It ALSO needs
``Origin: https://tv.apple.com`` — without the Origin header even
the public catalog returns 401. The token is valid ~6 months
(decoded claims: iss O7NINZX510, exp ~2027-01). The module
re-scrapes it at runtime; it is never stored in a file.

TV link flow (link.apple.com, per Apple Support): the TV shows a
short code, the user signs in with their Apple ID at link.apple.com
and types the code; the page registers the device via the
offers/device endpoint above. The code is used in memory only.

Capture (never invented; "—" for unexposed fields): Apple ID email,
name, Apple ID / dsid, storefront/country, language, 2FA, Apple TV+
subscription (plan, status, trial, renews/next billing), ALL
subscriptions on the account, payment methods (brand / last4 IF
exposed), Amp storefront. Devices are NOT exposed by any of these
endpoints — the capture honestly shows "—" for devices.
"""

import json
import re
import urllib.parse
from datetime import datetime, timezone

import requests

import proxyconf  # noqa: E402  (central proxy config + fallback)
import uiformat  # noqa: E402

APPLE_TIMEOUT = 20
MAX_ACCOUNTS_PER_CODE = 30

TV_HOME_URL = "https://tv.apple.com/"
ACCOUNT_DATA_URL = "https://amp-account.tv.apple.com/account/v2/data"
SUBSCRIPTIONS_URL = "https://buy.itunes.apple.com/commerce/web/subscription"
PAYMENT_OPTIONS_URL = "https://buy.itunes.apple.com/account/paymentOptions"
AMP_ME_STOREFRONT_URL = "https://amp-api.music.apple.com/v1/me/storefront"
AMP_CATALOG_CHARTS_URL = ("https://amp-api.music.apple.com/v1/catalog/"
                          "{storefront}/charts?types=albums&limit=1")
REGISTER_DEVICE_URL = ("https://buy.itunes.apple.com/commerce/account/"
                       "subscription/offers/device")
DEVICE_LINK_VALIDATE_URL = ("https://amp-account.tv.apple.com/account/"
                            "device-link/validate")

USER_AGENT = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/120.0.0.0 Safari/537.36")
ORIGIN = "https://tv.apple.com"

# Cookies that prove an Apple session. myacinfo is the Apple ID
# session cookie for the commerce/buy/amp-account endpoints;
# media-user-token is the MusicKit user token for the Amp API.
REQUIRED_COOKIES = ("myacinfo", "media-user-token")
SUPPORTING_COOKIES = ("itctx", "dslang", "aasp", "mz_at", "itspod",
                      "dslang2", "site")

_CODE_RE = re.compile(r"(?<!\w)([A-Za-z0-9]{4,8})(?!\w)")
_TOKEN_RE = re.compile(r"myacinfo=([^;\s]+)", re.IGNORECASE)
_MUT_RE = re.compile(r"media-user-token=([^;\s]+)", re.IGNORECASE)
_DEV_TOKEN_RE = re.compile(r'developerToken":"(eyJ[A-Za-z0-9._-]+)"')

# In-memory cache for the scraped developer token (public token,
# valid months; re-scraped when missing).
_DEV_TOKEN = None


def extract_apple_code(text):
    """The TV activation code from a message (4-8 alphanumerics).

    Apple TV shows a short alphanumeric code; the link endpoint
    takes it as a plain ``linkCode`` string, so the server is the
    authority on the exact format — here we only pull the most
    code-like token out of the message: a bare code on its own,
    else a mixed letter+digit token (ABC123), else an all-caps
    token as typed. Bare numbers and ordinary lowercase words are
    never a code. Returns "" when none.
    """
    if not text:
        return ""
    text = str(text)
    stripped = text.strip()
    if re.fullmatch(r"[A-Za-z0-9]{4,8}", stripped):
        return stripped.upper()
    for match in _CODE_RE.finditer(text):
        token = match.group(1)
        if (any(c.isalpha() for c in token)
                and any(c.isdigit() for c in token)):
            return token.upper()
    for match in re.finditer(r"(?<!\w)([A-Z0-9]{4,8})(?!\w)", text):
        token = match.group(1)
        if any(c.isalpha() for c in token):
            return token
    return ""


def apple_link_status():
    """One-line status of the Apple TV link research (for /start)."""
    return ("Apple TV+ TV login: send an Apple cookie file, then a "
            "TV code — the bot tries it via link.apple.com's API.")


def _regex_fallback(text):
    """Rescue session cookies buried in free prose."""
    found = {}
    for pattern, name in ((_TOKEN_RE, "myacinfo"),
                          (_MUT_RE, "media-user-token")):
        match = pattern.search(text or "")
        if match and match.group(1):
            found[name] = match.group(1)
    return found


def _json_cookies(obj):
    """Cookie dicts out of a JSON export (list of dicts or dict)."""
    found = {}
    if isinstance(obj, dict):
        obj = [obj]
    if not isinstance(obj, list):
        return found
    for item in obj:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or ""
        value = item.get("value") or ""
        if name and value:
            found.setdefault(name, value)
    return found


def _looks_netscape(parts):
    """True when a split line looks like a Netscape cookie row."""
    if len(parts) < 7:
        return False
    return (parts[1] in ("TRUE", "FALSE")
            and parts[2].startswith("/")
            and parts[3] in ("TRUE", "FALSE"))


def parse_apple_cookies_text(text):
    """Parse Apple cookies from messy/scattered text. Never raises.

    Handles Netscape tab-separated exports (skipping the header /
    comment lines, tolerating ``#HttpOnly_`` prefixes and
    space-separated lines), JSON exports, raw ``name=value`` header
    chunks, and free prose with a buried ``myacinfo`` or
    ``media-user-token``. The first value seen for a name wins
    (duplicates are the same session re-exported).
    """
    found = {}
    if not text:
        return found
    text = str(text)
    stripped = text.strip().lstrip("\ufeff")
    if stripped[:1] in ("[", "{"):
        try:
            found.update(_json_cookies(json.loads(stripped)))
        except Exception:
            pass
        if found.get("myacinfo") or found.get("media-user-token"):
            return found
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line:
            continue
        if line.startswith("#") and not line.startswith("#HttpOnly_"):
            continue
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_"):]
        parts = line.split("\t")
        if len(parts) < 7:
            parts = line.split()
        if _looks_netscape(parts):
            name, value = parts[5], parts[6]
            if name and name not in found:
                found[name] = value
            continue
        if "=" in line and ";" in line:
            for chunk in line.split(";"):
                chunk = chunk.strip()
                if "=" not in chunk:
                    continue
                name, value = chunk.split("=", 1)
                name, value = name.strip(), value.strip().strip("\"'")
                if name and value and name not in found:
                    found[name] = value
            continue
        if "=" in line:
            name, value = line.split("=", 1)
            name, value = name.strip(), value.strip().strip("\"'")
            if name and value and name not in found:
                found[name] = value
    if not found.get("myacinfo") and not found.get("media-user-token"):
        found.update({k: v for k, v in _regex_fallback(text).items()
                      if k not in found})
    return found


def parse_apple_cookies_bytes(data):
    """Parse Apple cookies from uploaded file bytes. Never raises."""
    if not data:
        return {}
    if isinstance(data, (bytes, bytearray)):
        for encoding in ("utf-8", "utf-8-sig", "latin-1"):
            try:
                return parse_apple_cookies_text(
                    bytes(data).decode(encoding))
            except Exception:
                continue
        return {}
    return parse_apple_cookies_text(data)


def validate_cookies(cookies):
    """True when the cookies can carry an Apple session at all."""
    cookies = cookies or {}
    return bool(cookies.get("myacinfo")
                or cookies.get("media-user-token"))


def apple_capture(cookies):
    """Instant capture from the cookies alone (no network).

    Only presence flags — no cookie values ever land in a capture.
    """
    cookies = cookies or {}
    return {
        "has_myacinfo": bool(cookies.get("myacinfo")),
        "has_media_user_token": bool(cookies.get("media-user-token")),
    }


def get_developer_token(request_fn=None):
    """Apple's public MusicKit developer token, scraped fresh.

    Fetched from https://tv.apple.com/ HTML (``developerToken`` is
    embedded inline). Cached in memory for the process. Returns ""
    when the scrape fails — callers then skip the Amp API calls
    and rely on the cookie endpoints.
    """
    global _DEV_TOKEN
    if _DEV_TOKEN:
        return _DEV_TOKEN
    try:
        if request_fn is not None:
            resp = request_fn({}, "GET", TV_HOME_URL)
            html = resp.get("text") or ""
        else:
            session = proxyconf.make_session()
            resp = session.get(TV_HOME_URL, headers={
                "User-Agent": USER_AGENT, "Accept": "text/html"},
                timeout=APPLE_TIMEOUT)
            html = resp.text or ""
    except Exception:
        return ""
    match = _DEV_TOKEN_RE.search(html or "")
    if match:
        _DEV_TOKEN = match.group(1)
        return _DEV_TOKEN
    return ""


# ---------------------------------------------------------------- requests
def _cookie_header(cookies):
    """Cookie header value for the parsed export."""
    return "; ".join("%s=%s" % (k, v)
                     for k, v in (cookies or {}).items() if v)


def _default_request(cookies, method, url, payload=None, headers=None):
    """One Apple API call. Returns {"status", "json"|None, "text",
    "error"|None}. Cookies travel as a Cookie header only, never in
    a query string or a log line. ``headers`` adds per-call headers
    (e.g. the Amp developer token + Origin)."""
    hdrs = {
        "accept": "application/json",
        "user-agent": USER_AGENT,
    }
    cookie = _cookie_header(cookies)
    if cookie:
        hdrs["cookie"] = cookie
    for key, value in (headers or {}).items():
        if value:
            hdrs[key] = value
    try:
        session = proxyconf.make_session()
        resp = session.request(
            method, url, headers=hdrs,
            json=payload if payload is not None else None,
            timeout=APPLE_TIMEOUT)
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


def _epoch_to_date(value):
    """Epoch seconds (or ms) / ISO date -> YYYY-MM-DD, or ""."""
    if value in (None, ""):
        return ""
    if isinstance(value, str) and "T" in value:
        return value[:10]
    try:
        num = int(value)
    except (TypeError, ValueError):
        return str(value)[:10] if isinstance(value, str) else ""
    if num > 10_000_000_000:  # milliseconds
        num //= 1000
    try:
        return datetime.fromtimestamp(num, tz=timezone.utc).strftime(
            "%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return ""


# ---------------------------------------------------------------- parsing
def _deep_find(obj, keys, _seen=None):
    """First value for any of ``keys`` anywhere in a JSON tree.

    Apple's authed response shapes are provisional (no live session
    yet), so capture looks keys up recursively instead of assuming
    a nesting level. ``keys`` are matched case-insensitively.
    Returns None when nothing matches.
    """
    if _seen is None:
        _seen = set()
    want = {k.lower() for k in keys}
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in want and value not in (None, ""):
                return value
        for value in obj.values():
            if id(value) in _seen:
                continue
            _seen.add(id(value))
            found = _deep_find(value, keys, _seen)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            if id(item) in _seen:
                continue
            _seen.add(id(item))
            found = _deep_find(item, keys, _seen)
            if found is not None:
                return found
    return None


def _deep_find_all(obj, key, _seen=None):
    """All values for ``key`` anywhere in a JSON tree."""
    out = []
    if _seen is None:
        _seen = set()
    if isinstance(obj, dict):
        for k, value in obj.items():
            if str(k).lower() == key.lower() and value not in (None, ""):
                out.append(value)
        for value in obj.values():
            if id(value) in _seen:
                continue
            _seen.add(id(value))
            out.extend(_deep_find_all(value, key, _seen))
    elif isinstance(obj, list):
        for item in obj:
            if id(item) in _seen:
                continue
            _seen.add(id(item))
            out.extend(_deep_find_all(item, key, _seen))
    return out


def _as_text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value if v not in (None, ""))
    return str(value)


def _parse_account_data(body):
    """Account fields out of /account/v2/data (shape provisional)."""
    if not isinstance(body, dict):
        return {}
    first = _deep_find(body, ("firstName", "firstname"))
    last = _deep_find(body, ("lastName", "lastname"))
    full = _deep_find(body, ("fullName", "name", "displayName"))
    email = _deep_find(body, ("email", "emailAddress", "appleId",
                              "primaryEmail"))
    out = {
        "first_name": _as_text(first),
        "last_name": _as_text(last),
        "full_name": _as_text(full) or " ".join(
            p for p in (_as_text(first), _as_text(last)) if p),
        "email": _as_text(email),
        "apple_id": _as_text(_deep_find(
            body, ("dsid", "appleId", "userId", "accountId", "id"))),
        "storefront": _as_text(_deep_find(
            body, ("storefront", "storefrontId"))),
        "country": _as_text(_deep_find(
            body, ("countryCode", "country", "territory"))),
        "language": _as_text(_deep_find(
            body, ("preferredLanguage", "language", "locale"))),
        "phone": _as_text(_deep_find(
            body, ("phoneNumber", "phone", "mobileNumber"))),
        "email_verified": _deep_find(
            body, ("isEmailVerified", "emailVerified", "verified")),
        "two_factor": _deep_find(
            body, ("twoFactorEnabled", "twoFactor", "is2FAEnabled")),
    }
    return {k: v for k, v in out.items() if v not in (None, "", False)
            or k in ("email_verified", "two_factor")}


def _is_apple_tv_sub(sub):
    """True when a subscription dict looks like Apple TV+."""
    blob = json.dumps(sub or {}, default=str).lower()
    return ("apple tv" in blob or "appletv" in blob
            or "com.apple.tv" in blob or "tvs.sbd" in blob
            or "tv.plus" in blob)


def _parse_subscriptions(body):
    """Subscription list out of /commerce/web/subscription.

    Returns {"subscriptions": [...normalized...], "apple_tv": {...}|{}}.
    Each subscription keeps every field the API exposed: product,
    status, trial, renewal / expiry, price, currency, auto-renew.
    """
    subs = []
    if isinstance(body, dict):
        raw = (body.get("subscriptions") or body.get("subscription")
               or body.get("items") or body.get("data") or [])
        if isinstance(raw, dict):
            raw = [raw]
    elif isinstance(body, list):
        raw = body
    else:
        raw = []
    for item in raw or []:
        if not isinstance(item, dict):
            continue
        product = _deep_find(item, ("productName", "productId",
                                    "name", "title", "offerName"))
        status = _deep_find(item, ("status", "state",
                                   "subscriptionStatus"))
        trial = _deep_find(item, ("isTrial", "inTrial", "trial",
                                  "isInTrialPeriod", "freeTrial"))
        renews = _deep_find(item, ("renewsAt", "renewsDate",
                                   "nextBillingDate", "renewalDate",
                                   "nextRenewalDate"))
        expires = _deep_find(item, ("expiresDate", "expiresAt",
                                    "expirationDate", "endDate",
                                    "endsAt"))
        subs.append({
            "product": _as_text(product),
            "status": _as_text(status),
            "trial": trial,
            "is_trial": bool(trial) if trial is not None else None,
            "renews_at": _epoch_to_date(renews),
            "expires_at": _epoch_to_date(expires),
            "price": _as_text(_deep_find(
                item, ("price", "amount", "nextBillingPrice",
                       "recurringPrice"))),
            "currency": _as_text(_deep_find(
                item, ("currency", "currencyCode"))),
            "auto_renew": _deep_find(
                item, ("autoRenew", "autoRenewal", "isAutoRenewable")),
            "group": _as_text(_deep_find(
                item, ("subscriptionGroupId", "groupId", "bundleId"))),
            "raw_product": _as_text(_deep_find(item, ("productId",))),
        })
    apple_tv = {}
    for sub in subs:
        if _is_apple_tv_sub(sub):
            apple_tv = sub
            break
    return {"subscriptions": subs, "apple_tv": apple_tv}


def _parse_payment_options(body):
    """Payment methods out of /account/paymentOptions.

    Returns a list of {type, brand, last4, expiry} — brand/last4
    only when Apple exposes them; otherwise the list is empty and
    the formatter shows "—".
    """
    methods = []
    if isinstance(body, dict):
        raw = (body.get("paymentMethods") or body.get("paymentInfos")
               or body.get("paymentOptions") or body.get("methods")
               or body.get("data") or [])
        if isinstance(raw, dict):
            raw = [raw]
    elif isinstance(body, list):
        raw = body
    else:
        raw = []
    for item in raw or []:
        if not isinstance(item, dict):
            continue
        brand = _deep_find(item, ("brand", "cardBrand", "cardType",
                                  "paymentMethodType", "type"))
        last4 = _deep_find(item, ("last4", "lastFourDigits",
                                  "lastFour", "cardLastFourDigits",
                                  "lastDigits"))
        expiry = _deep_find(item, ("expiry", "expirationDate",
                                   "expiryDate", "cardExpiry"))
        methods.append({
            "type": _as_text(brand),
            "brand": _as_text(brand),
            "last4": _as_text(last4),
            "expiry": _as_text(expiry),
        })
    return methods


def _parse_storefront(body):
    """Storefront fields out of Amp /v1/me/storefront."""
    if not isinstance(body, dict):
        return {}
    data = body.get("data") or body
    if isinstance(data, list):
        data = data[0] if data else {}
    if not isinstance(data, dict):
        return {}
    attrs = data.get("attributes") or {}
    return {
        "storefront_id": _as_text(data.get("id")),
        "storefront_name": _as_text(attrs.get("name")),
        "storefront_language": _as_text(
            attrs.get("defaultLanguageTag")),
        "storefront_languages": attrs.get("supportedLanguageTags") or [],
    }


# ---------------------------------------------------------------- capture
def fetch_apple_capture(cookies, request_fn=None, dev_token=None):
    """Full capture: account + subscriptions + payment + storefront.

    Returns {"account", "detail"} where account merges everything
    the endpoints expose. Any single endpoint failing does not kill
    the others; a 401 on the primary account endpoint means the
    session is dead. No cookie/token value is ever in the account.
    """
    req = request_fn or _default_request
    account = apple_capture(cookies)
    if not validate_cookies(cookies):
        return account, "no Apple session cookie in the file"
    detail = ""
    # 1. Account data (primary liveness gate).
    try:
        resp = req(cookies, "GET", ACCOUNT_DATA_URL)
    except Exception as exc:  # noqa: BLE001
        return account, "request failed: %s" % type(exc).__name__
    if resp.get("error"):
        return account, "request failed: %s" % resp["error"]
    status = resp.get("status")
    if status == 401:
        return account, "session rejected (HTTP 401)"
    if status == 403 and "URL Blocked" in (resp.get("text") or ""):
        return account, "endpoint blocked here (HTTP 403 URL Blocked)"
    if status == 200:
        account.update(_parse_account_data(resp.get("json")))
    else:
        detail = "account endpoint returned HTTP %s" % status
    # 2. Subscriptions (Apple TV+ plan / trial / renewal).
    try:
        resp = req(cookies, "GET", SUBSCRIPTIONS_URL)
    except Exception as exc:  # noqa: BLE001
        resp = {"status": None, "error": type(exc).__name__}
    if not resp.get("error") and resp.get("status") == 200:
        parsed = _parse_subscriptions(resp.get("json"))
        account["subscriptions"] = parsed["subscriptions"]
        account["subscription_count"] = len(parsed["subscriptions"])
        tv = parsed["apple_tv"]
        if tv:
            account["apple_tv_plus"] = True
            account["plan"] = tv.get("product") or "Apple TV+"
            account["subscription_status"] = tv.get("status")
            account["is_trial"] = tv.get("is_trial")
            account["renews_at"] = tv.get("renews_at")
            account["expires_at"] = tv.get("expires_at")
            account["next_billing_price"] = tv.get("price")
            account["subscription_currency"] = tv.get("currency")
            account["auto_renew"] = tv.get("auto_renew")
        else:
            account["apple_tv_plus"] = False
    elif resp.get("status") == 401:
        detail = detail or "subscriptions rejected (HTTP 401)"
    # 3. Payment methods (brand / last4 IF exposed).
    try:
        resp = req(cookies, "GET", PAYMENT_OPTIONS_URL)
    except Exception as exc:  # noqa: BLE001
        resp = {"status": None, "error": type(exc).__name__}
    if not resp.get("error") and resp.get("status") == 200:
        methods = _parse_payment_options(resp.get("json"))
        account["payment_methods"] = methods
        if methods:
            first = methods[0]
            account["payment_brand"] = first.get("brand")
            account["payment_last4"] = first.get("last4")
            account["payment_expiry"] = first.get("expiry")
    # 4. Amp storefront (needs dev token + media-user-token).
    media_token = (cookies or {}).get("media-user-token") or ""
    if media_token:
        token = dev_token
        if token is None:
            token = get_developer_token(request_fn)
        if token:
            try:
                resp = req(cookies, "GET", AMP_ME_STOREFRONT_URL,
                           None, {"Authorization": "Bearer " + token,
                                  "Origin": ORIGIN,
                                  "Media-User-Token": media_token})
            except Exception as exc:  # noqa: BLE001
                resp = {"status": None, "error": type(exc).__name__}
            if not resp.get("error") and resp.get("status") == 200:
                account.update(_parse_storefront(resp.get("json")))
            elif resp.get("status") == 401:
                detail = detail or "Amp storefront rejected (HTTP 401)"
    if account.get("email") or account.get("full_name"):
        account["status"] = "alive"
    elif account.get("apple_tv_plus") is not None:
        account["status"] = "alive"
    return account, detail


def check_apple_session(cookies, request_fn=None, dev_token=None):
    """Check one Apple TV+ session. Returns {"ok", "verdict",
    "detail", "account"} with verdict in {"ok", "cookie_expired",
    "blocked", "failed"}. A 401 means the session is dead/expired;
    a 403 "URL Blocked" page means the endpoint is blocked from
    here (an infra block, not proof the cookie is dead)."""
    if not validate_cookies(cookies):
        return {"ok": False, "verdict": "cookie_expired", "detail":
                "no Apple session cookie in the file",
                "account": {}}
    account, detail = fetch_apple_capture(cookies, request_fn,
                                          dev_token)
    if detail.startswith("session rejected"):
        return {"ok": False, "verdict": "cookie_expired",
                "detail": detail, "account": account}
    if detail.startswith("endpoint blocked"):
        return {"ok": False, "verdict": "blocked", "detail": detail,
                "account": account}
    if account.get("status") == "alive":
        return {"ok": True, "verdict": "ok",
                "detail": "session alive", "account": account}
    return {"ok": False, "verdict": "failed",
            "detail": detail or "session check failed",
            "account": account}


def check_one_account(cookies, request_fn=None, dev_token=None):
    """Check one account (same shape as the other service modules)."""
    return check_apple_session(cookies, request_fn, dev_token)


def check_accounts(accounts, progress_cb=None, check_fn=None):
    """Check many accounts. ``accounts`` is a list of {"cookies":
    {...}, "capture": {...}}. ``progress_cb`` is called as
    ``progress_cb(done, total, label)`` before each check. Returns
    {"results", "tried", "total"}. A check is read-only."""
    accounts = list(accounts or [])
    total = len(accounts)
    check = check_fn or check_one_account
    results = []
    for idx, acc in enumerate(accounts, start=1):
        capture = acc.get("capture") or {}
        label = (capture.get("email") or capture.get("full_name")
                 or "account %d" % idx)
        if progress_cb is not None:
            try:
                progress_cb(idx, total, label)
            except Exception:
                pass
        res = check(acc.get("cookies") or {})
        results.append(res)
    return {"results": results, "tried": len(results), "total": total}


# ---------------------------------------------------------------- TV link
def _classify_link(resp):
    """(verdict, detail) for a POST offers/device response.

    200 with no error fields -> success (device registered);
    200 errorNumber 3027 / MZCommerce.NoAuthorization -> bad_cookie
    (the session was rejected before the code was evaluated);
    200 with an invalid/expired/not-found code error -> invalid_code;
    401 -> bad_cookie; anything else -> failed. The exact
    invalid-code errorNumber is unknown until a live session tries
    a dummy code — any error body mentioning invalid/expired/not
    found is treated as invalid_code.
    """
    status = resp.get("status")
    body = resp.get("json") or {}
    if not isinstance(body, dict):
        body = {}
    err_num = body.get("errorNumber")
    err_key = str(body.get("errorMessageKey") or "")
    err_type = str(body.get("errorType") or "")
    err_msg = str(body.get("errorMessage") or "")
    blob = " ".join((err_key, err_type, err_msg)).lower()
    if status == 200 and err_num is None and not err_key:
        return "success", "TV linked to this account"
    if status == 401 or err_num == 3027 or "noauthorization" in blob:
        return "bad_cookie", ("account session rejected "
                              "(MZCommerce.NoAuthorization)")
    if status == 200 and any(word in blob for word in (
            "invalid", "expired", "not found", "notfound",
            "nocode", "badcode", "unrecognized")):
        return "invalid_code", "code invalid or expired"
    if status == 200 and err_num is not None:
        return "invalid_code", ("code rejected "
                                "(error %s)" % err_num)
    if status == 403 and "URL Blocked" in (resp.get("text") or ""):
        return "failed", "link endpoint blocked here (HTTP 403)"
    if status == 400:
        return "failed", "link rejected (HTTP 400%s)" % (
            (": %s" % err_msg) if err_msg else "")
    return "failed", "link endpoint returned HTTP %s%s" % (
        status, (": %s" % err_key) if err_key else "")


def link_apple_tv(cookies, code, request_fn=None):
    """Link a TV to this account with its activation code.

    POST /commerce/account/subscription/offers/device
    {"linkCode": code} with the session cookies. Returns {"ok",
    "verdict", "detail", "account"} where verdict is "success" |
    "invalid_code" | "bad_cookie" | "failed". The code is used in
    memory only, never logged.
    """
    code = (code or "").strip().upper()
    if not code or not code.isalnum() or not 4 <= len(code) <= 8:
        return {"ok": False, "verdict": "invalid_code",
                "detail": "not an Apple TV activation code",
                "account": {}}
    if not validate_cookies(cookies):
        return {"ok": False, "verdict": "bad_cookie",
                "detail": "no Apple session cookie in the file",
                "account": {}}
    req = request_fn or _default_request
    try:
        resp = req(cookies, "POST", REGISTER_DEVICE_URL,
                   {"linkCode": code})
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "verdict": "failed",
                "detail": "request failed: %s" % type(exc).__name__,
                "account": {}}
    if resp.get("error"):
        return {"ok": False, "verdict": "failed",
                "detail": "request failed: %s" % resp["error"],
                "account": {}}
    verdict, detail = _classify_link(resp)
    if verdict != "success":
        return {"ok": False, "verdict": verdict, "detail": detail,
                "account": {}}
    account, _detail = fetch_apple_capture(cookies, request_fn)
    return {"ok": True, "verdict": "success", "detail": detail,
            "account": account}


def try_one_apple_account(cookies, code, request_fn=None):
    """Check one account, then try the TV code on it.

    Returns {"ok", "verdict", "detail", "account"} where verdict is
    "success" | "invalid_code" | "bad_cookie" | "failed". A dead
    session is "bad_cookie" (never reported as a bad code).
    """
    session = check_apple_session(cookies, request_fn)
    if not session.get("ok"):
        verdict = ("bad_cookie"
                   if session.get("verdict") in
                   ("cookie_expired", "blocked", "failed")
                   else "failed")
        return {"ok": False, "verdict": verdict,
                "detail": session.get("detail") or "",
                "account": session.get("account") or {}}
    result = link_apple_tv(cookies, code, request_fn)
    if result.get("ok"):
        merged = dict(session.get("account") or {})
        merged.update(result.get("account") or {})
        result = dict(result)
        result["account"] = merged
    else:
        result = dict(result)
        result["account"] = session.get("account") or {}
    return result


def try_apple_tv_login(code, accounts, progress_cb=None,
                       attempt_fn=None,
                       max_accounts=MAX_ACCOUNTS_PER_CODE):
    """Try a TV activation code on loaded accounts, one by one.

    Returns {"ok", "verdict", "account", "tried", "total",
    "last_detail"} where verdict is "success" | "invalid_code" |
    "bad_cookie" | "failed" | "no_accounts". Stops at the first
    account that links the TV.
    """
    accounts = list(accounts or [])[:max_accounts]
    total = len(accounts)
    if total == 0:
        return {"ok": False, "verdict": "no_accounts", "account": None,
                "tried": 0, "total": 0,
                "last_detail": "no valid accounts loaded"}
    attempt = attempt_fn or try_one_apple_account
    tried = 0
    last_detail = ""
    saw_invalid = 0
    saw_bad_cookie = 0
    for acc in accounts:
        tried += 1
        capture = acc.get("capture") or {}
        label = (capture.get("email") or capture.get("full_name")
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


def format_apple_progress(tried, total, label=""):
    """One-line progress text for an Apple TV-code attempt."""
    bar = uiformat.progress_bar(tried, total)
    text = ("📺 <b>Apple TV login:</b> %s %d/%d" % (bar, tried, total))
    if label:
        text += "\nTrying %s…" % uiformat.safe(label)
    return text


def format_apple_success(account):
    """Success reply: FULL capture for one live Apple account (HTML).

    Everything the endpoints expose: account, Apple TV+
    subscription (plan / status / trial / renewal), ALL
    subscriptions on the account, payment methods (brand / last4
    IF exposed), storefront. Devices are NOT exposed by Apple's
    APIs, so they honestly show "—". No cookie/token value is ever
    printed here.
    """
    account = account or {}
    rows = [
        ("Email", _fmt(account.get("email"))),
        ("Name", _fmt(account.get("full_name"))),
        ("First name", _fmt(account.get("first_name"))),
        ("Last name", _fmt(account.get("last_name"))),
        ("Apple ID", _fmt(account.get("apple_id"))),
        ("Country", _fmt(account.get("country"))),
        ("Storefront", _fmt(account.get("storefront")
                            or account.get("storefront_id"))),
        ("Storefront name", _fmt(account.get("storefront_name"))),
        ("Language", _fmt(account.get("language")
                          or account.get("storefront_language"))),
        ("Phone", _fmt(account.get("phone"))),
        ("Email verified", _fmt(account.get("email_verified"))),
        ("2FA", _fmt(account.get("two_factor"))),
        ("Status", "Alive"),
    ]
    sections = [{"header": "Account", "rows": rows,
                 "slot": "user", "fallback": "👤"}]
    tv = account.get("apple_tv_plus")
    pass_rows = [
        ("Apple TV+", ("Yes" if tv else
                       "No" if tv is False else "—")),
        ("Plan", _fmt(account.get("plan"))),
        ("Subscription", _fmt(account.get("subscription_status"))),
        ("Trial", _fmt(account.get("is_trial"))),
        ("Renews", _fmt(account.get("renews_at"))),
        ("Expires", _fmt(account.get("expires_at"))),
        ("Next billing", _fmt(account.get("next_billing_price"))),
        ("Currency", _fmt(account.get("subscription_currency"))),
        ("Auto-renew", _fmt(account.get("auto_renew"))),
    ]
    sections.append({"header": "Apple TV+", "rows": pass_rows,
                     "slot": "pass", "fallback": "💳"})
    methods = account.get("payment_methods") or []
    if methods:
        pay_rows = []
        for idx, method in enumerate(methods, start=1):
            pay_rows.append(("Method %d type" % idx,
                             _fmt(method.get("type"))))
            pay_rows.append(("Method %d brand" % idx,
                             _fmt(method.get("brand"))))
            pay_rows.append(("Method %d last4" % idx,
                             _fmt(method.get("last4"))))
            pay_rows.append(("Method %d expiry" % idx,
                             _fmt(method.get("expiry"))))
        sections.append({"header": "Payment", "rows": pay_rows,
                         "slot": "card", "fallback": "💳"})
    else:
        sections.append({"header": "Payment",
                         "rows": [("Payment method", "—"),
                                  ("Card brand", "—"),
                                  ("Last 4", "— (not exposed)")],
                         "slot": "card", "fallback": "💳"})
    text = uiformat.capture_card(
        "Apple TV+ session alive!",
        sections,
        title_slot="appletv", title_fallback="📺")
    extra = []
    subs = account.get("subscriptions") or []
    if subs:
        extra.append("")
        extra.append("<b>All subscriptions (%d):</b>" % len(subs))
        for sub in subs:
            bits = [_fmt(sub.get("product"))]
            if sub.get("status"):
                bits.append("status %s" % sub["status"])
            if sub.get("is_trial"):
                bits.append("trial")
            if sub.get("renews_at"):
                bits.append("renews %s" % sub["renews_at"])
            if sub.get("expires_at"):
                bits.append("expires %s" % sub["expires_at"])
            if sub.get("price"):
                bits.append("%s %s" % (sub.get("currency") or "",
                                       sub["price"]))
            extra.append("• " + " — ".join(bits))
    extra.append("")
    extra.append("<b>Devices:</b> — (not exposed by Apple's APIs)")
    if extra:
        text = text + "\n" + "\n".join(extra)
    return text


def format_apple_failure(verdict, tried=0, total=0, detail=""):
    """Failure reply for an Apple TV-code attempt."""
    head = {"invalid_code": "❌ <b>Apple TV code invalid or expired</b>",
            "bad_cookie": "❌ <b>Apple session expired</b>",
            "failed": "❌ <b>Apple TV login failed</b>",
            "no_accounts": "❌ <b>No Apple accounts loaded</b>"}.get(
                verdict, "❌ <b>Apple TV login failed</b>")
    lines = [head]
    if total:
        lines.append("Tried %d/%d account(s)." % (tried, total))
    if detail:
        lines.append(uiformat.safe(detail))
    if verdict == "invalid_code":
        lines.append("Ask the TV for a fresh code and try again.")
    if verdict == "bad_cookie":
        lines.append("Send a fresh Apple cookie file and try again.")
    return "\n".join(lines)
