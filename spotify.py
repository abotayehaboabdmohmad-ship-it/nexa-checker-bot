"""Spotify session checker + Premium capture for the checker bot
(requests-only, no browser).

The user sends a Spotify cookie export; the bot validates the
session and returns the full capture (email, display name, country,
Premium/Free, followers). Pattern mirrors maxtv.py.

Technique — from public sources, verified live with dummy requests
(2026-12-07, no real cookie was available):
  - Token exchange: the web player mints an access token from the
    `sp_dc` cookie (valid ~1 year or until logout; `sp_key` is the
    second cookie the spotify-token library uses). Endpoint:
      GET https://open.spotify.com/api/token
          ?reason=transport&productType=web-player
      with the sp_dc/sp_key cookies on open.spotify.com.
    Response: {"clientId", "accessToken",
    "accessTokenExpirationTimestampMs", "isAnonymous"}.
    isAnonymous=false means a logged-in user session; without
    sp_dc the endpoint returns an anonymous token (useless for
    capture). yt-dlp uses the older alias
    GET https://open.spotify.com/get_access_token (same response).
  - Capture: GET https://api.spotify.com/v1/me with
    "Authorization: Bearer <accessToken>" returns id, display_name,
    email, country, product ("premium"/"free"/"open"),
    followers.total, explicit_content, images, href, uri,
    external_urls.

Enrichment (live sessions only — dead sessions cost no extra
calls):
  - Product state: GET https://spclient.wg.spotify.com/
    melody/v1/product_state with the web-player Bearer token and
    header app-platform: WebPlayer. Flat body: product,
    catalogue, country, on_demand, preferred_locale,
    selected_language. Endpoint PROVEN to exist: GET without a
    token returns HTTP 401 with an empty body.
  - Account overview page: GET https://www.spotify.com/us/
    account/overview/ with the full cookie jar (sp_t etc.).
    The plan NAME (Premium Family/Duo/Individual/Student),
    next billing and payment live here, not in /v1/me.
    Plan name is read from <span data-testid="plan-name-title">
    (verified live 2026-12-07 on a logged-in overview page),
    falling back to the __NEXT_DATA__ PlanCard "planName" and
    the legacy <h3 class="product-name"> (per the public
    GooogIe/Spotify-Login-API script). The page's __NEXT_DATA__
    also carries props.username (the account's user ID).
  - Family page: GET https://www.spotify.com/us/account/
    family/ (duo: .../account/duo/) with the cookie jar.
    The family invite link matches
    https://www.spotify.com/family/join/invite/<token>/
    (duo: .../duo/invite/<token>/); the address comes from the
    page's embedded data. Only fetched for Family/Duo plans.
  - LIVENESS GATE (2026-12-07 fix): the www.spotify.com
    session is the ground truth for "this account works", NOT
    the token endpoint. PROVEN LIVE: a pack file whose
    sp_dc is rejected by /api/token with HTTP 400
    "Unauthorized request" still renders the overview page
    LOGGED IN as that user (plan "Spotify Free") — and the
    same 400 comes back from the VPS (different network, no
    sandbox proxy), so it is Spotify refusing the sp_dc, not
    an infra block. The sp_dc cookie can be dead/rotated while
    the www session (sp_t) is still alive. So: a session is
    alive when the overview page is logged in, even when the
    token endpoint refuses the cookie; the token route is
    still tried for every www-alive session (it enriches the
    capture with /v1/me + product_state + family) and as a
    fallback when the overview page is a login page.
  - UNPROVEN LIVE (2026-12-07): the family/duo page parsing
    has NOT been verified against a live logged-in family page
    — no live family account was available. It is built from
    the documented structure above plus the pack's own invite
    files (which show the real invite-link + address format).
    A live family account is still needed to confirm it. Do
    not claim the family capture works live until that happens.
    (The OVERVIEW parsing, by contrast, IS proven live — see
    the plan-name-title / __NEXT_DATA__ notes above.)
  - The old home-hub API (www.spotify.com/<locale>/home-hub/
    api/v1/family/home/) is DEAD: every variant returns the
    generic 404 HTML page now, so it is not used.
  - The old /api/account/overview endpoint is also gone (404
    page).

Live probe evidence (dummy/empty requests, no real session):
  - GET open.spotify.com/api/token (no cookies) -> 400 JSON
    {"error": {"code": 400, "message": "Unauthorized request",
    "extra": {"_notes": "Usage of this endpoint is not permitted
    under the Spotify Developer Terms..."}}} — the route is real
    and refuses anonymous requests with structured JSON.
  - GET open.spotify.com/get_access_token -> 403 "URL Blocked"
    (Error 54113, proxy block page) from this sandbox: the egress
    proxy blocks that exact path. It is the FALLBACK here, because
    /api/token is reachable and returns structured JSON. If the
    bot ever runs somewhere that proxy is absent, the fallback
    may work there.
  - GET api.spotify.com/v1/me (no/dummy Bearer) -> 401 JSON
    {"error": {"status": 401, "message":
    "Missing/invalid/expired access token"}} — route proven.
  - POST accounts.spotify.com/oauth2/device/authorize with a dummy
    client_id -> 400 {"error": "invalid_client"} — route proven,
    and it confirms a valid (allowlisted TV-app) client_id is
    required.

Pair / TV activation — NOT implemented, and why:
  - The TV device flow is OAuth 2.0 Device Authorization Grant:
    the DEVICE requests a code from
    POST https://accounts.spotify.com/oauth2/device/authorize
    (needs an allowlisted TV app client_id — custom client_ids
    get "invalid_client"), the user approves at spotify.com/pair,
    the device polls POST https://accounts.spotify.com/api/token
    with grant_type=urn:ietf:params:oauth:grant-type:device_code.
  - The user-side approval (entering the code) is NOT a public
    API: spotify.com/pair redirects to a Next.js login/link flow
    (accounts.spotify.com/en/link/v2?flow_ctx=..., "pin-pair"
    app) that needs a logged-in browser session + flow context.
    No requests endpoint for "submit a pair code" could be
    established from public sources or live probes. So this
    module is checker + capture only; pair_activation_status()
    reports the honest verdict for the caller.

Cookie/token VALUES are never printed, logged, or stored; only
cookie names and coarse facts (has sp_dc?, anonymous?) are used.
"""

from __future__ import annotations

import json
import re
import requests

import proxyconf  # noqa: E402  (central proxy config + fallback)
import uiformat

SPOTIFY_TIMEOUT = 20

TOKEN_URLS = (
    "https://open.spotify.com/api/token",
    "https://open.spotify.com/get_access_token",
)
TOKEN_QUERY = {"reason": "transport", "productType": "web-player"}
ME_URL = "https://api.spotify.com/v1/me"

# Enrichment endpoints (see "Enrichment" in the module docstring).
# product_state is the web player's flat per-account object
# (product/country/locale); the account pages are the only place
# the plan NAME (Premium Family/Duo/Individual/Student), next
# billing, payment, and the family invite link + address live.
PRODUCT_STATE_URL = \
    "https://spclient.wg.spotify.com/melody/v1/product_state"
OVERVIEW_URL = "https://www.spotify.com/us/account/overview/"
FAMILY_URL = "https://www.spotify.com/us/account/family/"
DUO_URL = "https://www.spotify.com/us/account/duo/"

# Invite links seen in the wild (also present in the user's own
# pack invite files): spotify.com/family/join/invite/<token>/
# and spotify.com/duo/invite/<token>/.
_INVITE_RE = re.compile(
    r"https://www\.spotify\.com/(?:[a-z]{2}/)?"
    r"(?:family/join/invite|duo/invite)/[A-Za-z0-9]+/?")

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/120.0.0.0 Safari/537.36")

# Cookies that carry a Spotify web session. sp_dc is required;
# sp_key is used by the spotify-token flow and sent when present.
REQUIRED_COOKIES = ("sp_dc",)
OPTIONAL_COOKIES = ("sp_key",)

_CODE_RE = re.compile(r"(?<!\w)([A-Za-z0-9]{4,6})(?!\w)")
_NAME_RE = re.compile(r"^[A-Za-z0-9_\-.]+$")


def extract_spotify_code(text):
    """A 4-6 char pair code in a message, or None.

    Spotify pair PINs/codes are short alphanumerics, usually with
    a digit in them. Prefer the first 4-6 char token containing a
    digit (so "code 483920" yields 483920, not "code"); fall back
    to the first 4-6 char token. Kept for the day a pair endpoint
    exists; activation is not wired (see pair_activation_status)
    so a code alone links nothing yet.
    """
    if not text:
        return None
    tokens = _CODE_RE.findall(text.strip())
    for tok in tokens:
        if any(ch.isdigit() for ch in tok):
            return tok.upper()
    return tokens[0].upper() if tokens else None


def pair_activation_status():
    """Why pair/TV activation is not available via requests.

    Returns {"supported": False, "reason", "detail"} so the caller
    can surface the honest answer instead of pretending a code
    would work.
    """
    return {
        "supported": False,
        "reason": "no public pair-code endpoint",
        "detail": (
            "Spotify pair approval is a browser login/link flow "
            "(spotify.com/pair -> accounts.spotify.com/en/link/v2, "
            "pin-pair app); the device-authorize endpoint needs an "
            "allowlisted TV-app client_id (dummy client_id -> 400 "
            "invalid_client). There is no requests endpoint that "
            "submits a pair code, so this module checks + captures "
            "only. Use the pair page in a real browser instead."),
    }


# ---------------------------------------------------------------- cookies
def _regex_fallback(text):
    """Last-resort scan of free text for sp_dc / sp_key.

    Finds "sp_dc=<value>" / "sp_dc <value>" / "sp_dc: <value>"
    anywhere in the text (e.g. a cookie buried in pasted prose).
    Values are long base64url-ish strings; require >= 10 chars
    so short garbage never matches.
    """
    found = {}
    for name in ("sp_dc", "sp_key"):
        m = re.search(r"%s\s*[=:\s]\s*([A-Za-z0-9_\-+/=]{10,})"
                      % re.escape(name), text or "")
        if m:
            found[name] = m.group(1).strip().strip("\"'")
    return found


def _json_cookies(obj):
    """Extract {name: value} from a parsed JSON cookie export."""
    out = {}
    if isinstance(obj, dict):
        for key in ("cookies", "data", "items", "list"):
            if isinstance(obj.get(key), list):
                obj = obj[key]
                break
    if isinstance(obj, list):
        for item in obj:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            value = str(item.get("value") or item.get("val") or "").strip()
            if name and value:
                out[name] = value
    return out


def parse_spotify_cookies_text(text):
    """Smart parse of a Spotify cookie export, however messy.

    Accepts, in one input, any mix of:
      - Netscape tab-separated lines (7 fields), with or without
        the "# Netscape HTTP Cookie File" header and "#HttpOnly_"
        domain prefixes; space-separated lines are handled too.
      - JSON cookie arrays (Cookie-Editor / EditThisCookie) or a
        dict with a cookies/data/items/list key.
      - Raw Cookie header strings ("name=value; name=value").
      - Bare "name=value" lines, and free text with cookies
        embedded anywhere (regex fallback for sp_dc/sp_key).
    Tolerates blank lines, comment/garbage lines, extra
    whitespace, CRLF, BOM, duplicate names (last value wins) and
    cookies scattered out of order. Never raises on malformed
    input — garbage yields {} (or whatever could be salvaged).
    Returns {name: value}. Callers must never print values.
    """
    if not text:
        return {}
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    text = text.lstrip("\ufeff")
    stripped = text.strip()
    cookies = {}
    # JSON export? (array, or dict wrapping a cookie list)
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            cookies.update(_json_cookies(json.loads(stripped)))
        except Exception:
            cookies = {}
        if cookies:
            cookies.update(_regex_fallback(text))
            return cookies
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line:
            continue
        if line.startswith("#") and not line.startswith("#HttpOnly_"):
            continue  # Netscape header / comment lines
        line = re.sub(r"^#HttpOnly_", "", line)
        # Netscape-style: domain flag path flag expiry name value
        parts = line.split("\t")
        if len(parts) < 7:
            parts = line.split()
        if len(parts) >= 7:
            name = parts[5].strip()
            value = parts[6].strip()
            if name and value:
                cookies[name] = value
            continue
        # "name=value" or "name=value; ..." (raw header / bare line)
        if "=" in line:
            chunk = line.split(";", 1)[0]
            name, _, value = chunk.partition("=")
            name, value = name.strip(), value.strip().strip("\"'")
            if name and _NAME_RE.match(name) and value \
                    and "://" not in value:
                cookies[name] = value
    # Last resort: sp_dc/sp_key buried in free text.
    for name, value in _regex_fallback(text).items():
        cookies.setdefault(name, value)
    return cookies


def parse_spotify_cookies_bytes(data):
    """Parse uploaded bytes into {name: value}."""
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", errors="replace")
    else:
        text = data or ""
    return parse_spotify_cookies_text(text)


def validate_cookies(cookies):
    """(ok, message): is there a usable Spotify session cookie?"""
    for req in REQUIRED_COOKIES:
        if not (cookies or {}).get(req):
            return False, "Missing required cookie: %s" % req
    return True, "ok"


def spotify_capture(cookies):
    """Full capture available WITHOUT the Spotify API.

    Everything here comes from the export itself; API fields stay
    None/"—" until a live token + /v1/me call fills them in.
    """
    return {
        "email": None,
        "display_name": None,
        "user_id": None,
        "country": None,
        "plan": None,
        "plan_detail": None,
        "product": None,
        "subscription": None,
        "account_id": None,
        "status": None,
        "followers": None,
        "explicit_content": None,
        "images": 0,
        "profile_url": None,
        "spotify_uri": None,
        "href": None,
        "has_session_cookie": bool((cookies or {}).get("sp_dc")),
        "www_alive": False,
        "token_anonymous": None,
        "token_expires_ms": None,
        # product_state (spclient melody/v1/product_state)
        "product_state_product": None,
        "catalogue": None,
        "on_demand": None,
        "preferred_locale": None,
        "selected_language": None,
        # account overview page (plan NAME, billing, payment)
        "plan_name": None,
        "next_billing": None,
        "payment_method": None,
        # family / duo pages (only for Family/Duo plans)
        "family_invite_link": None,
        "family_address": None,
        "family_members": None,
        "family_slots_used": None,
        "family_slots_total": None,
        "duo_invite_link": None,
        "duo_address": None,
    }


# ---------------------------------------------------------------- HTTP
def _default_request(cookies, method, url, payload=None):
    """One Spotify API call. Returns {"status", "json"|None,
    "text", "error"|None}. Cookies are sent as a jar (the token
    endpoints read sp_dc/sp_key from them); a Bearer token is
    passed in ``payload`` as {"bearer": token} for /v1/me and
    product_state. Extra headers go in ``payload`` as
    {"headers": {...}} (product_state needs
    app-platform: WebPlayer). For www.spotify.com pages the same
    jar is sent (sp_t etc.) and the HTML body is returned in
    "text".
    """
    bearer = None
    extra_headers = {}
    if isinstance(payload, dict):
        bearer = payload.get("bearer")
        if isinstance(payload.get("headers"), dict):
            extra_headers = payload["headers"]
    headers = {
        "accept": "application/json",
        "user-agent": USER_AGENT,
        "referer": "https://open.spotify.com/",
    }
    if bearer:
        headers["authorization"] = "Bearer %s" % bearer
    headers.update(extra_headers)
    session = proxyconf.make_session()
    for name, value in (cookies or {}).items():
        try:
            session.cookies.set(name, value, domain=".spotify.com")
        except Exception:
            pass
    try:
        if method == "GET" and "get_access_token" in url \
                or method == "GET" and "/api/token" in url:
            resp = session.get(url, headers=headers,
                               params=TOKEN_QUERY,
                               timeout=SPOTIFY_TIMEOUT)
        else:
            resp = session.request(method, url, headers=headers,
                                   timeout=SPOTIFY_TIMEOUT)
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


def _token_from_body(body):
    """(token, expires_ms, anonymous) from a token response body."""
    body = body or {}
    token = body.get("accessToken") or body.get("access_token") or ""
    expires = body.get("accessTokenExpirationTimestampMs") \
        or body.get("expires_in")
    anonymous = body.get("isAnonymous")
    return token, expires, anonymous


def exchange_token(cookies, request_fn=None):
    """Mint a web-player access token from the sp_dc cookie.

    Tries /api/token first, then /get_access_token. Returns
    {"ok", "token", "expires_ms", "anonymous", "verdict",
    "detail"}. Verdicts: "ok" | "cookie_expired" | "blocked" |
    "failed". A 403 "URL Blocked" page (sandbox egress proxy) on
    ONE url only skips that url — it never overwrites an auth
    verdict another url already gave (a blocked fallback is not
    proof the cookie is dead). "blocked" is returned only when
    NO url produced a usable verdict (all urls blocked, or the
    primary blocked before any auth verdict). The token itself
    is returned only for the caller's immediate API calls,
    never for printing/logging.
    """
    req = request_fn or _default_request
    last_detail = ""
    auth_detail = ""
    saw_blocked = False
    for url in TOKEN_URLS:
        try:
            resp = req(cookies, "GET", url, None)
        except Exception as exc:  # noqa: BLE001
            last_detail = "request failed: %s" % type(exc).__name__
            continue
        if resp.get("error"):
            last_detail = "request failed: %s" % resp["error"]
            continue
        status = resp.get("status")
        body = resp.get("json") or {}
        text = resp.get("text") or ""
        if status == 403 and "URL Blocked" in text:
            # Infra/proxy block on THIS url only — remember it and
            # try the next url. Never return here: the primary
            # endpoint may already have rejected the cookie (400),
            # and that auth verdict is the real answer.
            saw_blocked = True
            last_detail = ("token endpoint blocked here (HTTP 403 "
                           "URL Blocked) — proxy/infra block")
            continue
        if status == 200:
            token, expires, anonymous = _token_from_body(body)
            if token:
                return {"ok": True, "token": token,
                        "expires_ms": expires,
                        "anonymous": anonymous,
                        "verdict": "ok",
                        "detail": "token minted"}
            # 200 but no token: the endpoint would not mint one
            # for this session — usable evidence the cookie is
            # dead, so it counts as an auth verdict, not a block.
            auth_detail = ("token endpoint answered 200 but issued "
                           "no access token — cookie likely expired")
            last_detail = auth_detail
            continue
        if status in (400, 401):
            # Auth rejection on this URL — try the next one before
            # concluding the cookie is dead (the two endpoints
            # refuse anonymous requests in different ways).
            err = (body.get("error") or {})
            msg = err.get("message") if isinstance(err, dict) \
                else str(err)
            auth_detail = ("cookie rejected (HTTP %s%s)"
                           % (status, (": %s" % msg) if msg else ""))
            last_detail = auth_detail
            continue
        last_detail = "token endpoint returned HTTP %s" % status
    if auth_detail:
        return {"ok": False, "token": "", "expires_ms": None,
                "anonymous": None, "verdict": "cookie_expired",
                "detail": auth_detail}
    if saw_blocked:
        return {"ok": False, "token": "", "expires_ms": None,
                "anonymous": None, "verdict": "blocked",
                "detail": "token endpoint blocked here (HTTP 403 "
                          "URL Blocked) — proxy/infra block, not "
                          "proof the cookie is dead"}
    return {"ok": False, "token": "", "expires_ms": None,
            "anonymous": None, "verdict": "failed",
            "detail": last_detail or "token exchange failed"}


def _parse_me(body):
    """Capture fields from a GET /v1/me 200 body.

    The Web API returns: id, display_name, email, country,
    product ("premium"/"free"/"open"), followers.total,
    explicit_content, images, href, uri, external_urls.
    Plan name / next billing / payment are NOT in this body —
    they live on the account-overview web page, not in /v1/me.
    """
    body = body or {}
    out = {}
    if body.get("id"):
        out["user_id"] = body["id"]
        out["account_id"] = body["id"]
    if body.get("display_name"):
        out["display_name"] = body["display_name"]
    if body.get("email"):
        out["email"] = body["email"]
    if body.get("country"):
        out["country"] = body["country"]
    if body.get("href"):
        out["href"] = body["href"]
    if body.get("uri"):
        out["spotify_uri"] = body["uri"]
    external = body.get("external_urls") or {}
    if isinstance(external, dict) and external.get("spotify"):
        out["profile_url"] = external["spotify"]
    elif body.get("id"):
        out["profile_url"] = ("https://open.spotify.com/user/"
                              "%s" % body["id"])
    product = body.get("product")
    if product:
        out["product"] = product
        out["plan"] = {"premium": "Premium", "free": "Free",
                       "open": "Free"}.get(str(product).lower(),
                                           str(product))
        out["plan_detail"] = str(product)
    followers = body.get("followers") or {}
    if isinstance(followers.get("total"), int):
        out["followers"] = followers["total"]
    explicit = body.get("explicit_content") or {}
    if "filter_enabled" in explicit:
        out["explicit_content"] = explicit.get("filter_enabled")
    if isinstance(body.get("images"), list):
        out["images"] = len(body["images"])
    return out


def fetch_spotify_capture(cookies, request_fn=None):
    """Full capture: www overview page FIRST, then the token route.

    The www session is the liveness gate (2026-12-07 fix — see
    the module docstring): /api/token returns HTTP 400 for
    cookies whose www.spotify.com session is still alive, so a
    session is alive when the overview page is logged in even
    when the token endpoint refuses the cookie. The token route
    is still tried for every www-alive session (it enriches the
    capture with /v1/me + product_state + family) and as a
    fallback when the overview page is a login page.

    Returns (capture, token_result). The token result carries
    the verdict/detail for the caller; the token itself is
    never put in the capture. The capture carries
    "www_alive" (True when the overview page was logged in).
    """
    capture = spotify_capture(cookies)
    overview = fetch_overview(cookies, request_fn=request_fn)
    www_alive = bool(overview)
    if www_alive:
        capture.update(overview)
        if overview.get("username") and not capture.get("user_id"):
            capture["user_id"] = overview["username"]
        capture["status"] = "logged-in session"
    token_res = exchange_token(cookies, request_fn=request_fn)
    capture["token_anonymous"] = token_res.get("anonymous")
    capture["token_expires_ms"] = token_res.get("expires_ms")
    if not token_res.get("ok"):
        return capture, token_res
    if token_res.get("anonymous") is True:
        if www_alive:
            return capture, token_res
        return capture, dict(token_res, ok=False,
                             verdict="cookie_expired",
                             detail="token is anonymous — the sp_dc "
                                    "cookie is not a logged-in session")
    req = request_fn or _default_request
    try:
        resp = req(cookies, "GET", ME_URL,
                   {"bearer": token_res["token"]})
    except Exception as exc:  # noqa: BLE001
        if www_alive:
            return capture, token_res
        return capture, dict(token_res, ok=False, verdict="failed",
                             detail="profile fetch failed: %s"
                                    % type(exc).__name__)
    if resp.get("error"):
        if www_alive:
            return capture, token_res
        return capture, dict(token_res, ok=False, verdict="failed",
                             detail="profile fetch failed: %s"
                                    % resp["error"])
    if resp.get("status") == 200:
        capture.update(_parse_me(resp.get("json") or {}))
        if capture.get("email"):
            capture["status"] = "logged-in session"
            _enrich_capture(capture, cookies, token_res["token"],
                            request_fn=request_fn)
        return capture, token_res
    if resp.get("status") in (401, 403):
        if www_alive:
            return capture, token_res
        return capture, dict(token_res, ok=False,
                             verdict="cookie_expired",
                             detail="profile fetch rejected (HTTP %s) — "
                                    "session cookie expired"
                                    % resp.get("status"))
    if www_alive:
        return capture, token_res
    return capture, dict(token_res, ok=False, verdict="failed",
                         detail="profile fetch returned HTTP %s"
                                % resp.get("status"))


# ------------------------------------------------------- enrichment
# Everything below runs ONLY for a live session (token ok +
# /v1/me 200). Each step is best-effort and wrapped so a failure
# never turns a live session into a failed check: fields stay
# None ("—") when the page/endpoint does not expose them.
#
# Live-proof status (2026-12-07):
#  - product_state: endpoint PROVEN to exist — GET without a
#    token returns HTTP 401 with an empty body (the route is
#    real and refuses anonymous requests). Body shape is the
#    flat per-account object documented by the public
#    spotifyscraper library (product, catalogue, country,
#    on_demand, preferred_locale, selected_language).
#  - overview page: PROVEN LIVE — a pack file's cookies render
#    the logged-in overview page (username in __NEXT_DATA__
#    props.username, plan in <span data-testid="plan-name-title">
#    and in the __NEXT_DATA__ PlanCard props). The www session
#    is the liveness gate (see the module docstring).
#  - family / duo pages: UNPROVEN LIVE — no live family
#    account was available to verify the logged-in HTML. Parsing
#    is built from documented structure: the invite links match
#    https://www.spotify.com/family/join/invite/<token>/ and
#    .../duo/invite/<token>/ (proven by the user's own pack
#    invite files), and the address comes from the page's
#    embedded data. A live family account is still needed to
#    confirm the exact logged-in page structure — until then
#    these fields are best-effort and stay "—" when absent.
#    Do NOT claim the family capture works live until a live
#    family account has verified it.

def _parse_product_state(body):
    """Capture fields from a product_state 200 body (flat object)."""
    body = body or {}
    out = {}
    if body.get("product"):
        out["product_state_product"] = str(body["product"])
    if body.get("catalogue"):
        out["catalogue"] = str(body["catalogue"])
    if body.get("country"):
        out["country"] = out.get("country") or str(body["country"])
    if "on_demand" in body:
        out["on_demand"] = body["on_demand"]
    if body.get("preferred_locale"):
        out["preferred_locale"] = str(body["preferred_locale"])
    if body.get("selected_language"):
        out["selected_language"] = str(body["selected_language"])
    return out


def fetch_product_state(token, request_fn=None):
    """GET melody/v1/product_state with the web-player token.

    Returns the parsed fields ({} on any failure). Never raises.
    """
    req = request_fn or _default_request
    try:
        resp = req({}, "GET", PRODUCT_STATE_URL,
                   {"bearer": token,
                    "headers": {"app-platform": "WebPlayer"}})
    except Exception:  # noqa: BLE001
        return {}
    if resp.get("error") or resp.get("status") != 200:
        return {}
    return _parse_product_state(resp.get("json") or {})


def _strip_tags(text):
    """Remove HTML tags + entities from a short snippet. Tags are
    replaced by a space so words on either side do not glue
    together (e.g. "2027</p><p>Payment" must not become
    "2027Payment")."""
    text = re.sub(r"<[^>]+>", " ", text or "")
    for entity, char in (("&amp;", "&"), ("&lt;", "<"),
                         ("&gt;", ">"), ("&quot;", '"'),
                         ("&#39;", "'"), ("&nbsp;", " ")):
        text = text.replace(entity, char)
    return " ".join(text.split())


def _is_login_page(html):
    """True when the page is the logged-out login flow, not the
    account page (with a dead session www.spotify.com/account/*
    renders the authn-web login app)."""
    html = html or ""
    return ("authn-web" in html or "flowId" in html
            or "redirectUrl" in html)


def _parse_overview_html(html):
    """Plan name / next billing / payment from the overview page.

    Plan name (in priority order):
      1. the current page's <span data-testid="plan-name-title">
         (verified live 2026-12-07 on a logged-in overview page);
      2. the page's __NEXT_DATA__ PlanCard props "planName";
      3. the legacy <h3 class="product-name"> (per the public
         GooogIe/Spotify-Login-API script).
    Username: the page's __NEXT_DATA__ props.username (verified
    live 2026-12-07 — it is the account's user ID). Next
    billing / payment: labelled text on the page; several label
    variants are tried, None when the page does not show them.
    A logged-in page also sets "www_alive": True (the liveness
    gate — see the module docstring). Never raises; returns {}
    for a login page.
    """
    if not html or _is_login_page(html):
        return {}
    out = {"www_alive": True}
    data = _next_data_json(html)
    if isinstance(data, dict):
        props = data.get("props") if isinstance(
            data.get("props"), dict) else {}
        username = props.get("username")
        if isinstance(username, str) and username.strip():
            out["username"] = username.strip()
        else:
            found = _walk_for_keys(data, {"username"})
            if isinstance(found.get("username"), str) \
                    and found["username"].strip():
                out["username"] = found["username"].strip()
    name = None
    m = re.search(r'data-testid="plan-name-title"[^>]*>(.*?)</span>',
                  html, re.S | re.I)
    if m:
        name = _strip_tags(m.group(1))
    if not name and isinstance(data, dict):
        found = _walk_for_keys(data, {"planName"})
        if isinstance(found.get("planName"), str):
            name = found["planName"].strip()
    if not name:
        m = re.search(
            r'<h3[^>]*class="[^"]*product-name[^"]*"[^>]*>(.*?)</h3>',
            html, re.S | re.I)
        if m:
            name = _strip_tags(m.group(1))
    if name:
        out["plan_name"] = name
    # The stripped text must NOT include <script> contents: the
    # page's __NEXT_DATA__ JSON carries ids like
    # "premium-plan-card-overview-v2" that a loose label regex
    # would mistake for a payment method.
    text = _strip_tags(re.sub(
        r"<script[^>]*>.*?</script>", " ", html, flags=re.S | re.I))
    _DATE_RES = (
        r"\d{1,2} [A-Za-z]{3,9} \d{4}",       # 15 January 2027
        r"[A-Za-z]{3,9} \d{1,2}, \d{4}",      # January 15, 2027
        r"\d{4}-\d{2}-\d{2}",                 # 2027-01-15
        r"\d{1,2}/\d{1,2}/\d{4}",             # 15/01/2027
    )
    for label in ("Your next billing date is",
                  "Next billing date", "Next payment date",
                  "Your next payment is due"):
        m = re.search(re.escape(label), text, re.I)
        if not m:
            continue
        window = text[m.end():m.end() + 80]
        for pat in _DATE_RES:
            dm = re.search(pat, window)
            if dm:
                out["next_billing"] = dm.group(0)
                break
        if out.get("next_billing"):
            break
    # Payment: only accept a value that looks like a payment
    # method — a card brand, "ending in", or a masked number
    # (• / *). The page also contains banner text like "Your
    # last payment didn't work" — matching "Payment" there
    # would capture garbage ("didn") — and ids like
    # "premium-plan-card-overview-v2", so the bare "Card" label
    # is not used and a bare digit is not enough proof.
    _PAYMENT_HINTS = ("visa", "mastercard", "amex",
                      "american express", "paypal", "ending",
                      "•", "*")
    for label in ("Payment method", "Payment"):
        for m in re.finditer(
                re.escape(label) + r"\s*:?\s*([A-Za-z0-9 •*\-]+)",
                text, re.I):
            value = m.group(1).strip()[:60]
            if len(value) < 3:
                continue
            if any(h in value.lower()
                   for h in _PAYMENT_HINTS):
                out["payment_method"] = value
                break
        if out.get("payment_method"):
            break
    return out


def fetch_overview(cookies, request_fn=None):
    """GET the account overview page and parse plan details.

    Returns {} on any failure or when the session is logged out.
    Never raises.
    """
    req = request_fn or _default_request
    try:
        resp = req(cookies, "GET", OVERVIEW_URL, None)
    except Exception:  # noqa: BLE001
        return {}
    if resp.get("error") or resp.get("status") != 200:
        return {}
    return _parse_overview_html(resp.get("text") or "")


def _next_data_json(html):
    """The __NEXT_DATA__ JSON blob of a www.spotify.com page, or
    None. Never raises."""
    m = re.search(
        r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>',
        html or "", re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except Exception:  # noqa: BLE001
        return None


def _walk_for_keys(obj, wanted, found=None, depth=0):
    """Collect values of dict keys named in ``wanted`` anywhere in
    a nested JSON blob (max depth 8). Never raises."""
    if found is None:
        found = {}
    if depth > 8 or not isinstance(obj, (dict, list)):
        return found
    items = obj.items() if isinstance(obj, dict) \
        else enumerate(obj)
    for key, value in items:
        if isinstance(key, str) and key in wanted \
                and key not in found \
                and isinstance(value, (str, int, float, list)):
            found[key] = value
        if isinstance(value, (dict, list)):
            _walk_for_keys(value, wanted, found, depth + 1)
    return found


def _parse_family_html(html):
    """Family invite link + address + members/slots from the
    family page HTML. Invite links match the proven format
    spotify.com/family/join/invite/<token>/; the address is
    read from the page's embedded data (keys: address,
    homeAddress, formattedAddress, streetAddress, postalAddress)
    with a labelled-text fallback. Returns {} for a login page.
    Never raises.
    """
    if not html or _is_login_page(html):
        return {}
    out = {}
    m = _INVITE_RE.search(html)
    if m:
        link = m.group(0)
        if "/family/join/invite/" in link:
            out["family_invite_link"] = link
        elif "/duo/invite/" in link:
            out["duo_invite_link"] = link
    data = _next_data_json(html)
    if isinstance(data, dict):
        found = _walk_for_keys(
            data, {"address", "homeAddress", "formattedAddress",
                   "streetAddress", "postalAddress"})
        for key in ("formattedAddress", "homeAddress", "address",
                    "streetAddress", "postalAddress"):
            if isinstance(found.get(key), str) and found[key].strip():
                out["family_address"] = found[key].strip()[:200]
                break
        members = _walk_for_keys(data, {"members"})
        if isinstance(members.get("members"), list):
            names = []
            for member in members["members"]:
                if isinstance(member, dict):
                    name = (member.get("displayName")
                            or member.get("name")
                            or member.get("username")
                            or member.get("email"))
                    if name:
                        names.append(str(name))
            if names:
                out["family_members"] = names
        slots = _walk_for_keys(data, {"usedSlots", "totalSlots",
                                      "slotsUsed", "slotsTotal"})
        if isinstance(slots.get("usedSlots"), int):
            out["family_slots_used"] = slots["usedSlots"]
        if isinstance(slots.get("totalSlots"), int):
            out["family_slots_total"] = slots["totalSlots"]
    if "family_address" not in out:
        # Strip <script> contents first (see _parse_overview_html):
        # the __NEXT_DATA__ JSON would otherwise pollute the
        # labelled-text search.
        text = _strip_tags(re.sub(
            r"<script[^>]*>.*?</script>", " ", html,
            flags=re.S | re.I))
        m = re.search(r"Address\s*:?\s*([A-Za-z0-9 ,.\-#]+)",
                      text, re.I)
        if m and len(m.group(1).strip()) >= 5:
            out["family_address"] = m.group(1).strip()[:200]
    return out


def _parse_duo_html(html):
    """Duo invite link + address from the duo page HTML."""
    if not html or _is_login_page(html):
        return {}
    out = {}
    m = _INVITE_RE.search(html)
    if m:
        out["duo_invite_link"] = m.group(0)
    family = _parse_family_html(html)
    if family.get("family_address"):
        out["duo_address"] = family["family_address"]
    return out


def fetch_family_details(cookies, request_fn=None, plan_name=None):
    """Family/Duo capture from the family/duo account pages.

    Fetches the family page (and the duo page when the plan is
    Duo). Returns the parsed fields ({} on any failure). Only
    call for Family/Duo plans — other plans have no family
    home. Never raises.
    """
    req = request_fn or _default_request
    out = {}
    try:
        resp = req(cookies, "GET", FAMILY_URL, None)
    except Exception:  # noqa: BLE001
        resp = None
    if resp and not resp.get("error") and resp.get("status") == 200:
        out.update(_parse_family_html(resp.get("text") or ""))
    if plan_name and "duo" in str(plan_name).lower():
        try:
            resp = req(cookies, "GET", DUO_URL, None)
        except Exception:  # noqa: BLE001
            resp = None
        if resp and not resp.get("error") \
                and resp.get("status") == 200:
            out.update(_parse_duo_html(resp.get("text") or ""))
    return out


def _enrich_capture(capture, cookies, token, request_fn=None):
    """Best-effort enrichment for a live session: product_state,
    overview page (plan name / billing / payment), then the
    family/duo pages when the plan is Family/Duo. Never raises
    and never changes the alive verdict — fields stay None when
    a page/endpoint does not expose them.
    """
    try:
        capture.update(fetch_product_state(token, request_fn))
    except Exception:  # noqa: BLE001
        pass
    try:
        overview = fetch_overview(cookies, request_fn)
    except Exception:  # noqa: BLE001
        overview = {}
    capture.update(overview)
    plan_name = capture.get("plan_name") or ""
    if "family" in str(plan_name).lower() \
            or "duo" in str(plan_name).lower():
        try:
            capture.update(fetch_family_details(
                cookies, request_fn, plan_name=plan_name))
        except Exception:  # noqa: BLE001
            pass


def check_spotify_session(cookies, request_fn=None):
    """Is this Spotify session usable?

    Returns {"alive", "detail", "capture", "verdict"}. Alive
    means EITHER the www.spotify.com session is logged in (the
    account overview page renders for this user — the liveness
    gate since 2026-12-07, because /api/token returns HTTP 400
    for cookies whose www session is still alive) OR a
    non-anonymous token was minted AND /v1/me returned 200
    (the token fallback, for sessions whose www page is a
    login page). The verdict is "alive" | "cookie_expired" |
    "blocked" | "failed" — carried through so callers never
    have to guess it back from the detail string.
    """
    capture, token_res = fetch_spotify_capture(
        cookies, request_fn=request_fn)
    if capture.get("www_alive"):
        return {"alive": True,
                "detail": "www session alive — the account "
                          "overview page is logged in",
                "capture": capture, "verdict": "alive"}
    if token_res.get("ok") and capture.get("email"):
        return {"alive": True, "detail": "session alive",
                "capture": capture, "verdict": "alive"}
    return {"alive": False,
            "detail": token_res.get("detail") or "session check failed",
            "capture": capture,
            "verdict": token_res.get("verdict") or "failed"}


def check_one_account(cookies, request_fn=None):
    """Check ONE Spotify account (session + full capture).

    Returns {"ok", "verdict", "detail", "account"} where verdict
    is "alive" | "cookie_expired" | "blocked" | "failed".
    """
    session = check_spotify_session(cookies, request_fn=request_fn)
    account = dict(session.get("capture") or {})
    if session.get("alive"):
        return {"ok": True, "verdict": "alive",
                "detail": session.get("detail") or "session alive",
                "account": account}
    detail = session.get("detail") or "session dead"
    verdict = session.get("verdict")
    if verdict not in ("alive", "cookie_expired", "blocked",
                       "failed"):
        # Fallback: derive from the detail string (legacy path).
        if "blocked" in detail:
            verdict = "blocked"
        elif "expired" in detail or "anonymous" in detail:
            verdict = "cookie_expired"
        else:
            verdict = "failed"
    return {"ok": False, "verdict": verdict, "detail": detail,
            "account": account}


def check_accounts(accounts, progress_cb=None, check_fn=None):
    """Check the loaded Spotify accounts, one by one.

    ``accounts`` is a list of {"cookies": {...}, "capture": {...}}.
    ``progress_cb`` is called as ``progress_cb(done, total, label)``
    before each check. Returns {"results", "tried", "total"} where
    each result is check_one_account's dict merged with the loaded
    capture. No account is "consumed" here — a check is read-only.
    """
    accounts = list(accounts or [])
    total = len(accounts)
    check = check_fn or check_one_account
    results = []
    for idx, acc in enumerate(accounts, start=1):
        capture = acc.get("capture") or {}
        label = (capture.get("email") or capture.get("account_id")
                 or "account %d" % idx)
        if progress_cb is not None:
            try:
                progress_cb(idx, total, label)
            except Exception:
                pass
        res = check(acc.get("cookies") or {})
        merged = dict(capture or {})
        merged.update(res.get("account") or {})
        res = dict(res)
        res["account"] = merged
        results.append(res)
    return {"results": results, "tried": len(results), "total": total}


# ---------------------------------------------------------------- format
def _fmt(value, default="—"):
    if value is None or value == "":
        return default
    return str(value).encode("utf-8", errors="replace").decode("utf-8")


def format_spotify_success(account):
    """Success reply: full capture for one live Spotify account (HTML).

    Same spirit as the Max/Netflix HIT blocks: every field the
    account exposes, "—" for anything not exposed. The raw cookie
    / access token is NEVER printed here. Plan name / next
    billing / payment come from the account overview page and
    family details from the family page (see the enrichment
    section in the module docstring — those are best-effort and
    stay "—" when the page does not expose them).
    """
    account = account or {}
    plan = account.get("plan")
    rows = [
        ("Email", _fmt(account.get("email"))),
        ("Display Name", _fmt(account.get("display_name"))),
        ("User ID", _fmt(account.get("user_id"))),
        ("Country", _fmt(account.get("country"))),
        ("Profile", _fmt(account.get("profile_url"))),
        ("Plan", _fmt(plan)),
        ("Product", _fmt(account.get("product"))),
        ("Subscription", _fmt(account.get("subscription"))),
        ("Followers", _fmt(account.get("followers"))),
        ("Explicit filter", _fmt(account.get("explicit_content"))),
        ("Images", _fmt(account.get("images"))),
        ("Locale", _fmt(account.get("preferred_locale"))),
        ("Status", _fmt(account.get("status"))),
    ]
    sections = [{"header": "Account", "rows": rows,
                 "slot": "user", "fallback": "👤"}]
    plan_rows = [
        ("Plan name", _fmt(account.get("plan_name"))),
        ("Next billing", _fmt(account.get("next_billing"))),
        ("Payment", _fmt(account.get("payment_method"))),
    ]
    if any(account.get(k) for k in
           ("plan_name", "next_billing", "payment_method")):
        sections.append({"header": "Plan", "rows": plan_rows,
                         "slot": "card", "fallback": "💳"})
    family_rows = [
        ("Invite link", _fmt(account.get("family_invite_link"))),
        ("Address", _fmt(account.get("family_address"))),
        ("Members", _fmt(", ".join(
            account.get("family_members") or [])
            if account.get("family_members") else None)),
        ("Slots", _fmt(
            "%s/%s" % (account.get("family_slots_used"),
                       account.get("family_slots_total"))
            if account.get("family_slots_used") is not None
            else None)),
        ("Duo invite", _fmt(account.get("duo_invite_link"))),
        ("Duo address", _fmt(account.get("duo_address"))),
    ]
    if any(account.get(k) for k in
           ("family_invite_link", "family_address",
            "family_members", "duo_invite_link", "duo_address")):
        sections.append({"header": "Family", "rows": family_rows,
                         "slot": "family", "fallback": "👪"})
    text = uiformat.capture_card(
        "Spotify session alive!",
        sections,
        title_slot="spotify", title_fallback="🎵")
    extra = []
    if plan == "Premium":
        extra.append("Premium: yes (product=premium)")
    elif plan == "Free":
        extra.append("Premium: no (product=free)")
    if not account.get("plan_name"):
        extra.append("")
        extra.append("ℹ️ The plan name / next billing / payment "
                     "come from the account overview page — if "
                     "they show —, the page did not expose them "
                     "for this session.")
    if extra:
        text = text + "\n" + "\n".join(extra)
    return text


def format_spotify_failure(verdict, detail):
    """Failure reply: what went wrong and what to do next (HTML)."""
    if verdict == "cookie_expired":
        return (
            "<b>%s Spotify check failed — session expired.</b>\n\n"
            "%s\n\n"
            "The session is dead: the www.spotify.com account "
            "page shows the login screen AND the web-player "
            "token endpoint rejects the cookie.\n"
            "Re-export a FRESH Spotify session from your browser\n"
            "(stay logged in — do not log out, or the cookie is\n"
            "invalidated) and send the file again."
            % (uiformat.pe("error", "❌"), detail or ""))
    if verdict == "blocked":
        return (
            "<b>%s Spotify check blocked here.</b>\n\n"
            "%s\n\n"
            "This is an infra/proxy block on the token endpoint,\n"
            "not proof the cookie is dead. Retry later or from a\n"
            "network without that block."
            % (uiformat.pe("error", "❌"), detail or ""))
    if verdict == "no_accounts":
        return (
            "<b>%s No valid Spotify accounts loaded.</b>\n\n"
            "Send a Spotify cookie file first (it must contain the\n"
            "sp_dc cookie) so I have a session to check."
            % uiformat.pe("error", "❌"))
    return (
        "<b>%s Spotify check failed.</b>\n\n"
        "%s\n\n"
        "Try again with a fresh cookie export."
        % (uiformat.pe("error", "❌"),
           detail or "no success signal"))
