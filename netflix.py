"""Netflix activation-from-cookies client (requests only).

Session model (verified from public docs / checker projects, 2026-12-07):
- The session rides on cookies, chiefly ``NetflixId`` + ``SecureNetflixId``
  (+ ``nfvdid``, ``OptanonConsent``). No email/password login is used here.
- Session liveness: GET https://www.netflix.com/browse — a live session
  returns the profile gate / browse page; a dead one redirects to /login.
- Account details (plan, country, email, next billing date, profiles)
  come from https://www.netflix.com/YourAccount, parsed best-effort.
- Device activation: the TV shows an 8-digit code. The REAL submit is
  a GraphQL CLCS mutation, NOT a form POST — proven live 2026-12-07
  by reading the /tv2 page's own JS bundle (client.acf6ab69...js,
  deploy va1723429) and verifying both calls against the live API:
  1. CLCSHookV2 (persisted id e70eb580-...) loads the loginWeb flow
     entrypoint — the rendezvousCodeEntry screen — with variables
     {locale:"en-US", flowName:"loginWeb", parameters:[
     {growthAction:INITIATE_USER_JOURNEY},{fromTv:true}]}.
  2. CLCSScreenUpdate (persisted id 730bc8d4-...) submits the code
     with variables {format:"HTML", imageFormat:"PNG", locale:"en-US",
     serverState, serverScreenUpdate,
     inputFields:[{name:"rendezvousCode",
     value:{stringValue:<code>}}]}.
  Both go to POST https://www.netflix.com/graphql with
  extensions.persistedQuery {version:102, id} and the Shakti headers
  (x-netflix.context.ui-flavor:akira, X-Netflix.clientType:akira,
  x-netflix.request.clcs.bucket:high, x-netflix.request.client.context
  {"action":...}, x-netflix.context.operation-name). The /tv2 page
  SSR-embeds the same entrypoint screen (serverState +
  serverScreenUpdate) in netflix.reactContext.models.graphqlClcs, so
  the screen can also be read straight from a GET /tv2 — exactly what
  the browser does. Success is read from the mutation result ONLY:
  result.status=="SUCCESS" means the mutation ran, NOT that the TV
  linked — the verdict is the NEXT screen (a success screen vs the
  code-entry screen with the pin error "That code was incorrect").
  ok=True is reported ONLY when the TV appears in the account's
  devices list afterwards.
- DEAD ENDS (proven live 2026-12-07): a plain POST to /tv8 just
  re-renders the code-entry page and links nothing; a plain form POST
  to /tv2 (flow=websiteSignUp + authURL + flowMode + ...) is IGNORED
  by the server (HTTP 200, same page re-rendered, no signal) for
  fresh and dead codes alike — the /tv2 page is a JS/CLCS app, its
  only input is rendezvousCode and there is no <form action>. The
  earlier "success" from the /tv8 POST was a false positive (the
  bundle contains the i18n string "You successfully changed your
  plan"). Neither form POST is used anymore.
- nftoken: a one-tap login token minted from a live NetflixId cookie
  via Netflix's iOS FTL user API (createAutoLoginToken path
  ["account","token","default"]); the same token powers the PC
  (/login?nftoken=), phone (/unsupported?nftoken=) and TV
  (/tv2?nftoken= / /tv8?nftoken=) links (formats from the owner's
  nftoken_bot.py / bot_44.py). VERIFIED live 2026-12-07: minted via
  FTL, all five links signed in from clean sessions. LIFETIME ~60
  MINUTES (measured 3x: 59–60 min; web/login/tv sub-tokens share the
  same expiry; no longer-lived variant exists) — 24h is impossible,
  Netflix sets it. Mint fresh on demand (~2 s). NOTE: for this
  session the multi-path Argo response returns the token ONLY
  (value.account keys: ['token']) — account fields come from the web
  pages (deep_capture), not from Argo.
"""

import concurrent.futures
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import quote

import requests

log = logging.getLogger("netflix")

BROWSE_URL = "https://www.netflix.com/browse"
ACCOUNT_URL = "https://www.netflix.com/YourAccount"
ACTIVATE_URL = "https://www.netflix.com/tv8"
ACTIVATE_ALT_URL = "https://www.netflix.com/activate"
# The REAL activation endpoint (reference: netflix_tv_login.py, owner
# 2026-12-07): the TV code is submitted to /tv2, NOT /tv8. The /tv8
# page is a JS/CLCS form — a plain POST to it just re-renders the
# code-entry page and links nothing (proven live 2026-12-07).
TV2_URL = "https://www.netflix.com/tv2"
TV2_ORIGIN = "https://www.netflix.com"
TV2_REFERER = "https://www.netflix.com/tv2"

# --- CLCS GraphQL (the REAL TV activation path) -------------------------
# Extracted from the live /tv2 JS bundle (client.acf6ab69...js, deploy
# va1723429, 2026-12-07) and verified live the same day: the hook loads
# the code-entry screen, the screen update submits the code, and a
# dummy code (00000000) comes back as the pin error "That code was
# incorrect. Please try again." — proof the endpoint + payload are real.
# The persisted-query ids are per-deploy: if Netflix redeploys, the
# bundle hash changes and these ids may rotate — re-extract them from
# the current bundle (see README) when the hook starts returning
# PersistedQueryNotFound.
CLCS_GRAPHQL_URL = "https://www.netflix.com/graphql"
CLCS_HOOK_OP = "CLCSHookV2"
CLCS_HOOK_FIELD = "clcsHookV2"  # GraphQL field name (lowercase clcs)
CLCS_HOOK_ID = "e70eb580-f29b-4394-bb1c-2a1c4c824f39"
CLCS_UPDATE_OP = "CLCSScreenUpdate"
CLCS_UPDATE_FIELD = "clcsScreenUpdate"  # GraphQL field name
CLCS_UPDATE_ID = "730bc8d4-83fb-4fda-a465-0b370226dabd"
CLCS_FLOW_NAME = "loginWeb"
CLCS_LOCALE = "en-US"
CLCS_UI_VERSION_FALLBACK = "va1723429"

# --- nftoken (auto-login token) -------------------------------------------
# Minted from a live cookie session via Netflix's iOS FTL user API
# (public reference: harshitkamboj/Netflix-NFToken-Generator).
# GET ios.prod.ftl.netflix.com/iosui/user/15.48 with the NetflixId cookie;
# the token is at value.account.token.default.token (+ .expires, ms).
# The same token powers all three login links (PC / phone / TV) — only
# the path differs. Tokens are short-lived (about a day) and minted fresh.
NFTOKEN_API_URL = "https://ios.prod.ftl.netflix.com/iosui/user/15.48"
NFTOKEN_LINKS = {
    # Link formats from bot_44.py fetch_netflix_full (2026-12-07) —
    # same token, only the path differs. (The nftoken_bot.py wrapper
    # uses /login for PC and /tv2 for TV; /browse, /account and /tv8
    # are bot_44's variants and are verified live below.)
    "phone": "https://www.netflix.com/unsupported?nftoken={token}",
    "desktop": "https://www.netflix.com/browse?nftoken={token}",
    "account": "https://www.netflix.com/account?nftoken={token}",
    "login": "https://www.netflix.com/login?nftoken={token}",
    "tv": "https://www.netflix.com/tv8?nftoken={token}",
}
# Argo multi-path request (bot_44.py): EACH path is a SEPARATE ?path=
# query parameter. The single-path call returns only the token; the
# multi-path call returns the token AND the full account capture in
# one response (value.account.*).
NFTOKEN_PATHS = [
    '["account","token","default"]',
    '["account","membershipStatus"]',
    '["account","emailAddress"]',
    '["account","memberEmail"]',
    '["account","firstname"]',
    '["account","lastname"]',
    '["account","countryOfSignup"]',
    '["account","nextBillingDate"]',
    '["account","memberSince"]',
    '["account","planDescription"]',
    '["account","planName"]',
    '["account","currentPlanName"]',
    '["account","maxStreams"]',
    '["account","videoQuality"]',
    '["account","planPrice"]',
    '["account","subscriptionPrice"]',
    '["account","paymentMethodSummary"]',
    '["account","maskedCreditCard"]',
    '["account","phoneNumber"]',
    '["account","emailVerified"]',
    '["account","hasHousehold"]',
    '["account","numProfiles"]',
    '["account","isInFreeTrial"]',
    '["account","holdStatus"]',
    '["account","isAccountOnHold"]',
]
# Candidate extra token paths, probed read-only when measuring the
# token lifetime: if Netflix offers another token node with a longer
# expiry, this is where it would show up.
NFTOKEN_EXTRA_PATH_PROBES = [
    '["account","token","web"]',
    '["account","token","login"]',
    '["account","token","tv"]',
    '["account","autoLoginToken"]',
    '["account","loginToken"]',
]
NFTOKEN_BASE_PARAMS = {
    "appVersion": "15.48.1",
    "config": ('{"gamesInTrailersEnabled":"false",'
               '"isTrailersEvidenceEnabled":"false",'
               '"cdsMyListSortEnabled":"true",'
               '"kidsBillboardEnabled":"true",'
               '"billboardEnabled":"true",'
               '"roarEnabled":"false","sharksEnabled":"true"}'),
    "device_type": "NFAPPL-02-",
    "idiom": "phone",
    "iosVersion": "15.8.5",
    "isTablet": "false",
    "languages": "en-US",
    "locale": "en-US",
    "maxDeviceWidth": "375",
    "model": "saget",
    "modelType": "IPHONE8-1",
    "odpAware": "true",
    "pathFormat": "graph",
    "pixelDensity": "2.0",
    "progressive": "false",
    "responseFormat": "json",
}
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
NFTOKEN_UA = "Argo/15.48.1 (iPhone; iOS 15.8.5; Scale/2.00)"

# Code shown on the TV: exactly 8 digits (the CLCS field validates
# ^[0-9]*$; the reference normalizer accepts dashes/spaces too).
CODE_RE = re.compile(r"^\d{8}$")

# Markers used to classify pages. Best-effort only.
_LOGIN_MARKERS = ("netflix.com/login", "/login?", "sign in to netflix",
                  "id=\"login\"")
_ALIVE_MARKERS = ("profile-gate", "Who's watching", "profileGate",
                  "choose-profile", "browse", "lolomo")
# NOTE: there is deliberately NO generic "success" word list for tv2.
# The verdict comes from status + Location + body signals in
# _classify_tv2_result — page text alone never counts as success.


def _mask(value):
    """Short, non-reversible fingerprint for logging. Never the value."""
    value = str(value or "")
    if len(value) <= 8:
        return f"<{len(value)} chars>"
    return f"{value[:4]}...{value[-4:]} ({len(value)} chars)"


def _decode_json_escapes(s):
    """Decode \\uXXXX / \\xNN escapes Netflix embeds in page JSON."""
    if not s:
        return s
    try:
        s = re.sub(r"\\u([0-9a-fA-F]{4})",
                   lambda m: chr(int(m.group(1), 16)), s)
        s = re.sub(r"\\x([0-9a-fA-F]{2})",
                   lambda m: chr(int(m.group(1), 16)), s)
    except Exception:
        pass
    return s.strip()


def extract_auth_url(html):
    """The session's authURL from an account/home page (or None).

    The authURL binds the TV code to this session on the /tv2 submit.
    It is URL-escaped in the page JSON, so escapes are decoded and
    the value is unquoted (reference: netflix_tv_login.get_auth_url).
    """
    if not html:
        return None
    m = re.search(r'"authURL"\s*:\s*"([^"]+)"', html)
    if not m:
        return None
    auth = m.group(1)
    auth = re.sub(r"\\x([0-9a-fA-F]{2})",
                  lambda x: chr(int(x.group(1), 16)), auth)
    auth = auth.replace("\\u002F", "/").replace("\\u003D", "=")
    try:
        from urllib.parse import unquote
        auth = unquote(auth)
    except Exception:
        pass
    return auth or None


# ---------------------------------------------------------------- cookies
def load_cookies(path):
    """Load cookies from a file. Accepts three formats (auto-detected):

    1. Netscape export (tab/space-delimited, 7 columns) — the standard
       browser export used by the YouTube cookie file the owner sent.
    2. JSON array (EditThisCookie / Cookie-Editor export).
    3. Raw header / key=value pairs, e.g. ``NetflixId=...; SecureNetflixId=...``

    Returns {name: value}. Raises ValueError when nothing usable is found.
    ``NetflixId`` or ``SecureNetflixId`` must be present — without them
    Netflix has no session at all.
    """
    with open(path, encoding="utf-8", errors="ignore") as fh:
        text = fh.read()
    cookies = _parse_cookies_text(text)
    if not cookies:
        raise ValueError(f"no cookies found in {path}")
    if "NetflixId" not in cookies and "SecureNetflixId" not in cookies:
        raise ValueError(
            "no NetflixId / SecureNetflixId in file — not a Netflix session")
    log.info("loaded %d cookies (%s)", len(cookies),
             ", ".join(sorted(cookies)))
    return cookies


def _parse_cookies_text(text):
    cookies = {}
    stripped = text.strip()
    if not stripped:
        return cookies
    # JSON array export
    if stripped.startswith("["):
        try:
            items = json.loads(stripped)
        except ValueError:
            items = None
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and item.get("name"):
                    cookies[str(item["name"])] = str(item.get("value", ""))
            return cookies
    for raw in stripped.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Raw "Cookie:" header line
        if line.lower().startswith("cookie:"):
            line = line.split(":", 1)[1].strip()
        # Netscape: domain flag path secure expiry name value
        parts = re.split(r"\t+|\s+", line)
        if len(parts) >= 7 and parts[-2] and parts[-1]:
            # Heuristic: Netscape lines end with name + value and the
            # 5th field is a numeric expiry.
            if parts[4].isdigit():
                cookies[parts[5]] = parts[6]
                continue
        # key=value pairs separated by ';'
        for piece in line.split(";"):
            piece = piece.strip()
            if "=" in piece:
                name, _, value = piece.partition("=")
                name, value = name.strip(), value.strip()
                if name and value:
                    cookies[name] = value
    return cookies


# ---------------------------------------------------------------- parsing
def _ms_to_date(ms):
    try:
        return datetime.fromtimestamp(int(ms) / 1000,
                                      tz=timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return None


def _json_field(html, key, pattern=r'"value"\s*:\s*"([^"]*)"'):
    """Value of a Netflix fields-model entry, e.g. "nextBillingDate"."""
    m = re.search(r'"' + re.escape(key) + r'"\s*:\s*\{"fieldType":"[^"]*"'
                  r',\s*' + pattern, html or "")
    return m.group(1) if m else None


def _json_numeric(html, key):
    m = re.search(r'"' + re.escape(key) + r'"\s*:\s*\{"fieldType":"Numeric"'
                  r',\s*"value"\s*:\s*(\d+)', html or "")
    return int(m.group(1)) if m else None


def parse_devices(html):
    """Devices from /YourAccount's deviceManagementModel ONLY.

    Returns [{name, esn, most_recent_download}]. Scoped to the
    deviceManagementModel "devices" array — other "esn" fields elsewhere
    in the page (telemetry/session blobs) are NOT devices and must not
    be counted (a live 2026-12-07 run listed two phantom NFCDCH-02
    entries before this scoping fix).
    """
    out = []
    if not html:
        return out
    dm = html.find('"deviceManagementModel"')
    if dm < 0:
        return out
    arr = html.find('"devices":', dm)
    if arr < 0:
        return out
    start = html.find("[", arr)
    if start < 0:
        return out
    depth = 0
    end = None
    for i in range(start, len(html)):
        ch = html[i]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                end = i
                break
    if end is None:
        return out
    block = html[start:end + 1]
    for obj in re.finditer(r"\{[^{}]*\"esn\"\s*:\s*\"([^\"]+)\"[^{}]*\}",
                           block):
        chunk = obj.group(0)
        name = re.search(r'"name"\s*:\s*"((?:[^"\\]|\\.)*)"', chunk)
        dl = re.search(r'"mostRecentDownload"\s*:\s*"((?:[^"\\]|\\.)*)"',
                       chunk)
        out.append({
            "name": (_decode_json_escapes(name.group(1))
                     if name else None),
            "esn": _decode_json_escapes(obj.group(1)),
            "most_recent_download": (_decode_json_escapes(dl.group(1))
                                     if dl else None),
        })
    return out


def parse_profiles_from_browse(html):
    """Profile names from the /browse profile gate (all profiles)."""
    if not html:
        return []
    return list(dict.fromkeys(
        _decode_json_escapes(n)
        for n in re.findall(r'"profileName"\s*:\s*"([^"]+)"', html)))[:10]


def parse_account_page(html):
    """Deep account capture from the /YourAccount page.

    Returns everything the page actually shows (None for anything not
    found — never fabricated): plan, plan_price, currency, max_streams,
    video_quality, has_ads, plan_id, country, email, phone (masked +
    last 4), member_since, membership_status, next_billing, payment
    {type, method, last4}, devices, extra_members, profiles, name.
    Profile names come from /browse (see parse_profiles_from_browse);
    the account page itself only carries the current profile.
    """
    out = {"plan": None, "plan_price": None, "currency": None,
           "max_streams": None, "video_quality": None, "has_ads": None,
           "plan_id": None, "country": None, "email": None,
           "phone": None, "phone_last4": None, "member_since": None,
           "membership_status": None, "next_billing": None,
           "payment": {"type": None, "method": None, "last4": None},
           "devices": [], "extra_members": None, "profiles": [],
           "name": None, "free_trial": None, "is_test_account": None,
           "is_kids": None, "is_dvd": None, "hold_status": None}
    if not html:
        return out
    text = re.sub(r"<[^>]+>", " ", html)
    text = re.sub(r"\s+", " ", text)

    m = re.search(r'"localizedPlanName"\s*:\s*\{[^}]*"value"\s*:\s*"([^"]+)"',
                  html)
    if m:
        # The value may end in a \uXXXX escape (e.g. "Standar\u0064")
        # or be fully escaped (Arabic plan names) — decode it.
        out["plan"] = _decode_json_escapes(m.group(1))
    if not out["plan"]:
        # Fallback: plan name as visible text (older/simpler pages).
        m = re.search(
            r"\b(Premium|Standard with ads|Standard|Basic|Mobile)\b", text)
        if m:
            out["plan"] = m.group(1)
    m = re.search(r'"planPrice"\s*:\s*\{[^}]*"value"\s*:\s*"([^"]+)"', html)
    if m:
        price = _decode_json_escapes(m.group(1)).replace("\u00a0", " ")
        out["plan_price"] = price
        cur = re.match(r"([A-Z]{3})\b", price)
        out["currency"] = cur.group(1) if cur else None
    out["max_streams"] = _json_numeric(html, "maxStreams")
    out["video_quality"] = _json_field(html, "videoQuality")
    has_ads = re.search(r'"hasAds"\s*:\s*\{[^}]*"value"\s*:\s*(true|false)',
                        html)
    out["has_ads"] = (has_ads.group(1) == "true") if has_ads else None
    out["plan_id"] = _json_field(html, "planId")
    m = re.search(r'"countryOfSignup"\s*:\s*"([A-Z]{2})"', html)
    if not m:
        m = re.search(r'"currentCountry"\s*:\s*"([A-Z]{2})"', html)
    if m:
        out["country"] = m.group(1)
    m = re.search(r'"email"\s*:\s*\{[^}]*"value"\s*:\s*"([^"]+)"', html)
    if not m:
        # userInfo carries the real address, escaped (\x40 for @).
        m = re.search(r'"emailAddress"\s*:\s*"([^"]+)"', html)
    if not m:
        m = re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text)
    if m:
        out["email"] = _decode_json_escapes(
            m.group(1) if m.lastindex else m.group(0))
    m = re.search(r'"phoneNumberDigits"\s*:\s*\{[^}]*"value"\s*:\s*"([^"]+)"',
                  html)
    if m:
        phone = m.group(1)
        out["phone_last4"] = phone[-4:]
        out["phone"] = (phone[:3] + " ••• ••• " + phone[-4:]
                        if len(phone) > 7 else phone)
    ms = _json_numeric(html, "memberSince")
    if ms:
        out["member_since"] = _ms_to_date(ms)
    if not out["member_since"]:
        # Newer pages carry a LOCALIZED string ("July 2026" / Arabic).
        m = re.search(r'"memberSince"\s*:\s*"([^"]+)"', html)
        if m:
            out["member_since"] = _decode_json_escapes(m.group(1))
    m = re.search(r'"membershipStatus"\s*:\s*"([^"]+)"', html)
    if m:
        out["membership_status"] = m.group(1)
    # Account status flags from the userInfo object (what "on hold
    # and such things" means: trial, test, kids, DVD, membership).
    for key, field in (("isInFreeTrial", "free_trial"),
                       ("isTestAccount", "is_test_account"),
                       ("isKids", "is_kids"),
                       ("isDVD", "is_dvd")):
        m = re.search(r'"%s"\s*:\s*(true|false|null)' % key, html)
        if m and m.group(1) != "null":
            out[field] = (m.group(1) == "true")
    nb = _json_field(html, "nextBillingDate")
    out["next_billing"] = _decode_json_escapes(nb) if nb else None
    if not out["next_billing"]:
        m = re.search(
            r"(?:next billing|next payment|next charge)[^0-9]{0,20}"
            r"(\d{1,2}\s+\w+\s+\d{4}|\w+\s+\d{1,2},?\s+\d{4})",
            text, re.I)
        if m:
            out["next_billing"] = m.group(1)
    pm = re.search(
        r'"paymentMethods"\s*:\s*\{"fieldType":"Custom","value":\[\{'
        r'"fieldType":"Custom","value":\{"type":\{"fieldType":"String",'
        r'"value":"([^"]+)"\},"paymentMethod":\{"fieldType":"String",'
        r'"value":"([^"]+)"\},"displayText":\{"fieldType":"String",'
        r'"value":"([^"]*)"\}', html)
    if pm:
        disp = pm.group(3).strip()
        last4 = re.search(r"(\d{4})\s*$", disp)
        out["payment"] = {"type": pm.group(1), "method": pm.group(2),
                          "last4": last4.group(1) if last4 else None}
    m = re.search(r'"addOnSlots"\s*:\s*\{"fieldType":"Custom","value":\[(.*?)\]\}',
                  html)
    if m:
        out["extra_members"] = m.group(1).count('"fieldType"')
    m2 = re.search(r'"extraMemberSlots"\s*:\s*\[(.*?)\]', html)
    if m2 is not None and out["extra_members"] is None:
        out["extra_members"] = m2.group(1).count("{")
    out["devices"] = parse_devices(html)
    out["profiles"] = list(dict.fromkeys(
        _decode_json_escapes(n)
        for n in re.findall(r'"profileName"\s*:\s*"([^"]+)"', html)))[:10]
    if out["profiles"]:
        out["name"] = out["profiles"][0]
    return out


class _InputCollector(HTMLParser):
    """Collect every <input name=value> on the page (all forms + stray).

    The reference tv_login posts the whole page's inputs, not just the
    code form's — the server reads the code from the "code" /
    "tvLoginRendezvousCode" fields, which are NOT inputs on the live
    page and must be added by the caller.
    """

    def __init__(self):
        super().__init__()
        self.inputs = {}

    def handle_starttag(self, tag, attrs):
        if tag == "input":
            attrs = dict(attrs)
            name = attrs.get("name")
            if name:
                self.inputs[name] = attrs.get("value", "")


def collect_page_inputs(html):
    """All <input> name/value pairs on a page ({} on parse failure)."""
    parser = _InputCollector()
    try:
        parser.feed(html or "")
    except Exception:
        return {}
    return dict(parser.inputs)


# ---------------------------------------------------------------- nftoken
def _nftoken_headers():
    """Argo (iOS) headers for the FTL user API (fresh ids per call)."""
    import random
    guid = str(uuid.uuid4()).upper()
    top = str(uuid.uuid4()).upper()
    esn = ("NFAPPL-02-IPHONE8=1-PXA-"
           + "".join(random.choice("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
                     for _ in range(64)))
    return {
        "User-Agent": NFTOKEN_UA,
        "x-netflix.request.attempt": "1",
        "x-netflix.request.client.user.guid": guid,
        "x-netflix.context.profile-guid": guid,
        "x-netflix.request.routing":
            '{"path":"/nq/mobile/nqios/~15.48.0/user",'
            '"control_tag":"iosui_argo"}',
        "x-netflix.context.app-version": "15.48.1",
        "x-netflix.argo.translated": "true",
        "x-netflix.context.form-factor": "phone",
        "x-netflix.context.sdk-version": "2012.4",
        "x-netflix.client.appversion": "15.48.1",
        "x-netflix.context.max-device-width": "375",
        "x-netflix.argo.abtests": "",
        "x-netflix.context.os-version": "15.8.5",
        "x-netflix.request.client.context": '{"appState":"foreground"}',
        "x-netflix.context.ui-flavor": "argo",
        "x-netflix.argo.nfnsm": "9",
        "x-netflix.context.pixel-density": "2.0",
        "x-netflix.request.toplevel.uuid": top,
        "x-netflix.request.client.timezoneid": "Asia/Dhaka",
        "x-netflix.tracing.cl.useractionid": str(uuid.uuid4()).upper(),
        "x-netflix.client.type": "argo",
        "x-netflix.client.ftl.esn": esn,
        "x-netflix.context.locales": "en-US",
        "x-netflix.context.top-level-uuid": top,
        "x-netflix.client.iosversion": "15.8.5",
        "accept-language": "en-US;q=1",
        "x-netflix.context.os-version": "15.8.5",
    }


_QUALITY_MAP = {"UHD": "UHD 4K", "FHD": "FHD 1080p", "HD": "HD 720p",
                "SD": "SD 480p", "ULTRAHD": "UHD 4K", "FULLHD": "FHD 1080p",
                "HIGH": "HD 720p", "LOW": "SD 480p"}


def _argo_gv(acct, *keys):
    """Graph value: walk dict keys; unwrap {"value": ...} nodes.

    Returns None for missing keys and for {"$type": "error"} sentinels.
    """
    node = acct
    for k in keys:
        if not isinstance(node, dict):
            return None
        node = node.get(k)
    if isinstance(node, dict):
        if "$type" in node:
            return None
        if "value" in node:
            return node["value"]
    return node


def _argo_sv(acct, *keys):
    """Graph value as a clean string, or None when missing/empty."""
    v = _argo_gv(acct, *keys)
    if v is None:
        return None
    if isinstance(v, bool):
        return "Yes" if v else "No"
    s = str(v).strip()
    if not s or s.lower() in ("none", "null", "undefined", "n/a", "false"):
        return None
    return s


def parse_argo_account(acct):
    """Account capture from one Argo multi-path response (value.account).

    Same fields as the web /YourAccount capture (bot_44.py
    fetch_netflix_full): email, name, country, plan, member_since,
    next_billing, plan_price, quality, max_streams, num_profiles,
    payment {type, last4}, phone (masked + last4), email_verified,
    membership_status, extra_members (household), free_trial,
    hold_status. None for anything missing — never fabricated.
    The web capture adds what Argo lacks: profile NAMES and devices.
    """
    out = {"email": None, "name": None, "country": None, "plan": None,
           "member_since": None, "next_billing": None, "plan_price": None,
           "quality": None, "max_streams": None, "num_profiles": None,
           "payment": {"type": None, "last4": None},
           "phone": None, "phone_last4": None, "email_verified": None,
           "membership_status": None, "extra_members": None,
           "free_trial": None, "hold_status": None}
    if not isinstance(acct, dict):
        return out
    for key in ("emailAddress", "memberEmail"):
        email = _argo_sv(acct, key)
        if email and "@" in email:
            out["email"] = email
            break
    fname = _argo_sv(acct, "firstname")
    lname = _argo_sv(acct, "lastname")
    if fname and lname:
        out["name"] = f"{fname} {lname}"
    elif fname or lname:
        out["name"] = fname or lname
    out["country"] = _argo_sv(acct, "countryOfSignup")
    for key in ("planDescription", "currentPlanName", "planName"):
        plan = _argo_sv(acct, key)
        if plan:
            out["plan"] = plan
            break
    out["next_billing"] = _argo_sv(acct, "nextBillingDate")
    out["member_since"] = _argo_sv(acct, "memberSince")
    for key in ("subscriptionPrice", "planPrice"):
        price = _argo_sv(acct, key)
        if price and re.search(r"\d", price):
            out["plan_price"] = _decode_json_escapes(price).replace(
                "\u00a0", " ")
            break
    raw_q = _argo_sv(acct, "videoQuality")
    if raw_q:
        out["quality"] = _QUALITY_MAP.get(
            raw_q.upper().replace("_", "").replace(" ", ""), raw_q)
    ms = _argo_gv(acct, "maxStreams")
    if ms is not None and str(ms).strip().isdigit():
        out["max_streams"] = int(str(ms).strip())
    npv = _argo_gv(acct, "numProfiles")
    if npv is not None and str(npv).strip().isdigit():
        out["num_profiles"] = int(str(npv).strip())
    pay = _argo_sv(acct, "paymentMethodSummary")
    if pay:
        m = re.search(r"(\d{4})\s*$", pay)
        m2 = re.match(r"([A-Za-z]+)", pay)
        out["payment"] = {"type": m2.group(1).title() if m2 else None,
                          "last4": m.group(1) if m else None}
    else:
        card = _argo_sv(acct, "maskedCreditCard")
        if card:
            m = re.search(r"(\d{4})\s*$", card)
            out["payment"] = {"type": None,
                              "last4": m.group(1) if m else None}
    phone = _argo_sv(acct, "phoneNumber")
    if phone:
        out["phone_last4"] = phone[-4:]
        out["phone"] = (phone[:3] + " \u2022\u2022\u2022 \u2022\u2022\u2022 " + phone[-4:]
                        if len(phone) > 7 else phone)
    ev = _argo_gv(acct, "emailVerified")
    if ev is not None:
        out["email_verified"] = bool(ev)
    out["membership_status"] = _argo_sv(acct, "membershipStatus")
    hh = _argo_gv(acct, "hasHousehold")
    if hh is not None:
        out["extra_members"] = bool(hh)
    ft = _argo_gv(acct, "isInFreeTrial")
    if ft is not None:
        out["free_trial"] = bool(ft)
    hold = _argo_sv(acct, "holdStatus")
    hold_flag = _argo_gv(acct, "isAccountOnHold")
    if hold_flag:
        out["hold_status"] = "Yes"
    elif hold:
        out["hold_status"] = hold
    return out


def fetch_nftoken(cookies, session=None, extra_paths=None, timeout=30,
                  proxies=None):
    """Mint an nftoken via the iOS Argo API (multi-path, bot_44.py).

    GET ios.prod.ftl.netflix.com/iosui/user/15.48 with the NetflixId
    cookie; each requested path is a SEPARATE ?path= query parameter.
    The token lives at value.account.token.default.token (+ .expires);
    the SAME response carries the full account capture.

    ``timeout`` is the per-request timeout (the checker passes its
    10s CHECK_TIMEOUT; the old hardcoded 30s made a dead network
    look like a 30s hang per session). ``proxies`` is an optional
    requests proxies dict (applied only when this function builds
    its own session — a caller-supplied session keeps its own
    proxies).

    Returns {"ok": True, "token", "expires" (epoch s), "expires_text",
    "account": parse_argo_account(...)} or {"ok": False, "detail",
    "dead": bool, "network_error": bool}. 401/403 or an explicit token
    error node = dead cookie; 429/5xx or network failure = transient
    (retry) with network_error True — a transport failure must never
    be reported as a dead cookie. The token is never logged.
    """
    netflix_id = (cookies or {}).get("NetflixId")
    if not netflix_id:
        return {"ok": False, "detail": "NetflixId cookie missing",
                "dead": True, "network_error": False}
    sess = session or requests.Session()
    if session is None and proxies:
        sess.proxies.update(proxies)
    headers = _nftoken_headers()
    headers["Cookie"] = "NetflixId=" + netflix_id
    paths = list(NFTOKEN_PATHS) + list(extra_paths or [])
    params = list(NFTOKEN_BASE_PARAMS.items()) + [
        ("path", p) for p in paths]
    try:
        resp = sess.get(NFTOKEN_API_URL, params=params, headers=headers,
                        timeout=timeout)
    except Exception as exc:
        return {"ok": False,
                "detail": f"nftoken request failed: {type(exc).__name__} "
                          "(transient \u2014 retry)",
                "dead": False, "network_error": True}
    if resp.status_code in (401, 403):
        return {"ok": False,
                "detail": f"nftoken endpoint returned HTTP "
                          f"{resp.status_code} \u2014 cookie rejected (dead)",
                "dead": True, "network_error": False}
    if resp.status_code != 200:
        return {"ok": False,
                "detail": f"nftoken endpoint returned HTTP "
                          f"{resp.status_code} (transient \u2014 retry)",
                "dead": False, "network_error": True}
    try:
        data = resp.json()
    except Exception:
        return {"ok": False,
                "detail": "nftoken endpoint returned non-JSON "
                          "(transient \u2014 retry)",
                "dead": False, "network_error": True}
    acct = (data.get("value") or {}).get("account") or {}
    token_node = (acct.get("token") or {}).get("default") or {}
    if isinstance(token_node, dict) and token_node.get("$type") == "error":
        return {"ok": False,
                "detail": "Netflix explicitly reports the token invalid "
                          "(dead cookie)",
                "dead": True, "network_error": False}
    token = token_node.get("token") if isinstance(token_node, dict) else None
    expires = token_node.get("expires") if isinstance(token_node, dict) \
        else None
    if not token:
        return {"ok": False,
                "detail": "no token in Argo response (dead cookie)",
                "dead": True, "network_error": False}
    if isinstance(expires, int) and len(str(expires)) == 13:
        expires //= 1000
    text = None
    if isinstance(expires, int):
        try:
            text = datetime.fromtimestamp(
                expires, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except Exception:
            text = None
    return {"ok": True, "token": token, "expires": expires,
            "expires_text": text, "account": parse_argo_account(acct),
            "network_error": False}


def build_nftoken_links(token):
    """The three login links for one token (PC / phone / TV).

    Same token, only the path differs — exactly the links the owner
    sent as examples. The token is URL-encoded (it contains / and +).
    """
    enc = quote(token, safe="")
    return {name: tmpl.format(token=enc)
            for name, tmpl in NFTOKEN_LINKS.items()}


def verify_nftoken_link(url, timeout=30, proxies=None):
    """GET a login link with a CLEAN session (no cookies) and check it
    signs in.

    Proof is EITHER browse/profile-gate markers in the body OR the
    session holding NetflixId + SecureNetflixId cookies after the GET:
    /login?nftoken= does NOT redirect server-side (the page stays on
    /login) but it DOES set the session cookies — a final-URL-only
    check wrongly fails it (proven live 2026-12-07).

    NOTE: opening the link may consume a single-use token — verify with
    one minted token, then mint a FRESH token for delivery.
    Returns {"ok", "final_url", "detail"}.
    """
    sess = requests.Session()
    if proxies:
        sess.proxies.update(proxies)
    sess.headers.update({"User-Agent": UA})
    try:
        resp = sess.get(url, timeout=timeout)
    except Exception as exc:
        return {"ok": False, "final_url": None,
                "detail": f"link GET failed: {type(exc).__name__}"}
    final = getattr(resp, "url", "") or ""
    body = (resp.text or "").lower()
    has_markers = any(m.lower() in body for m in _ALIVE_MARKERS)
    has_cookies = bool(sess.cookies.get("NetflixId")
                       and sess.cookies.get("SecureNetflixId"))
    if has_markers or has_cookies:
        return {"ok": True, "final_url": final,
                "detail": ("signed in — " +
                           ("browse/profile-gate markers present"
                            if has_markers else
                            "NetflixId + SecureNetflixId cookies set"))}
    if "login" in final.lower():
        return {"ok": False, "final_url": final,
                "detail": "landed on /login with no session cookies — "
                          "token did not sign in"}
    return {"ok": False, "final_url": final,
            "detail": "no signed-in markers and no session cookies "
                      "after opening the link"}


class _FormParser(HTMLParser):
    """Collect the first form that contains a code-like input."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self._current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self._current = {"action": attrs.get("action", ""),
                             "method": attrs.get("method", "get").lower(),
                             "inputs": {}}
            self.forms.append(self._current)
        elif tag == "input" and self._current is not None:
            name = attrs.get("name") or attrs.get("id")
            if name:
                self._current["inputs"][name] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._current = None


def parse_activation_form(html, page_url):
    """Find the activation form: returns {action, method, fields, code_field}
    or None when no form with a code input can be determined.

    The code input is any input whose name/id contains 'code' (Netflix
    uses a code field on /tv8 and /activate); all other inputs are sent
    back unchanged (hidden anti-CSRF fields such as authURL).
    """
    parser = _FormParser()
    try:
        parser.feed(html or "")
    except Exception:
        return None
    for form in parser.forms:
        code_field = None
        for name in form["inputs"]:
            if "code" in name.lower():
                code_field = name
                break
        if code_field is None:
            continue
        action = form["action"] or page_url
        if action.startswith("/"):
            action = "https://www.netflix.com" + action
        elif not action.startswith("http"):
            action = page_url
        return {"action": action, "method": form["method"] or "post",
                "fields": dict(form["inputs"]), "code_field": code_field}
    return None


def _classify_tv2_result(status, location, body):
    """Verdict for the /tv2 code submit (reference: netflix_tv_login).

    The submit is sent with allow_redirects=False, so the decision is
    made from the status + Location header + body — NOT from page
    text alone (the old tv8 flow misread the i18n string "You
    successfully changed your plan" as success):
    - body says the code wasn't right        -> invalid_code
    - Location has tv/out/success, activate/success or "success"
                                              -> success
    - body has tvLoginSuccess / loginSuccess / "isActivated":true
                                              -> success
    - HTTP 500 with no Location              -> success (known Netflix
      quirk: the TV logs in anyway — linkage is still verified after)
    - 301/302/303/307/308 to a Location away from tv2/login/error
                                              -> success
    - anything else                           -> failed (code incorrect
      or expired)
    Returns (classification, detail).
    """
    loc = (location or "").lower()
    text = body or ""
    if ("That code wasn't right" in text
            or "Invalid code" in text):
        return "invalid_code", "server says the code wasn't right"
    if any(sig in loc for sig in ("tv/out/success", "activate/success",
                                  "success")):
        return "success", f"redirect to {location}"
    if any(sig in text for sig in ('"tvLoginSuccess"', '"loginSuccess"',
                                   '"isActivated":true')):
        return "success", "success signal in response body"
    if status == 500 and not location:
        return ("success",
                "HTTP 500 with no Location (known Netflix quirk — TV "
                "logs in anyway; linkage verified separately)")
    if status in (301, 302, 303, 307, 308):
        if location and "tv2" not in loc and "login" not in loc \
                and "error" not in loc:
            return "success", f"redirect ({status}) to {location}"
        return ("failed",
                f"redirect ({status}) to {location or '(none)'} — "
                "stayed on tv2/login/error")
    return ("failed",
            f"no success signal (HTTP {status}, "
            f"Location: {location or '(none)'}) — code incorrect "
            "or expired")


# ------------------------------------------------------- CLCS GraphQL
def _deep_unescape(obj):
    """Resolve \\xNN escapes Netflix embeds in SSR JSON, recursively."""
    if isinstance(obj, str):
        prev, cur = None, obj
        while cur != prev:
            prev, cur = cur, _decode_json_escapes(cur)
        return cur
    if isinstance(obj, dict):
        return {_deep_unescape(k): _deep_unescape(v)
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_deep_unescape(v) for v in obj]
    return obj


def extract_react_context(html):
    """The netflix.reactContext object SSR-embedded in a page, or None.

    The page embeds it as ``netflix.reactContext = {...};`` with \\xNN
    escapes (invalid JSON until resolved). Returns the parsed dict
    with escapes resolved, or None when the page has no such blob.
    """
    if not html:
        return None
    m = re.search(r"netflix\.reactContext\s*=\s*(\{.*\});</script>",
                  html, re.S)
    if not m:
        return None
    raw = re.sub(r"(?<!\\)\\x([0-9a-fA-F]{2})",
                 lambda x: chr(int(x.group(1), 16)), m.group(1))
    try:
        return _deep_unescape(json.loads(raw))
    except Exception:
        return None


def extract_ab_headers(html):
    """The X-Netflix.* platform headers from a page's abContext model.

    The /tv2 page embeds them (uiVersion, browserName/Version, os
    name/full name/version, clientType). Returns {} when absent — the
    caller falls back to the known-good defaults.
    """
    ctx = extract_react_context(html)
    try:
        headers = (((ctx or {}).get("models") or {}).get("abContext")
                   or {}).get("data", {}).get("headers") or {}
    except Exception:
        return {}
    return {k: str(v) for k, v in headers.items()
            if isinstance(k, str) and k.lower().startswith("x-netflix")}


def _screen_update_from_screen(screen):
    """The Continue button's serverScreenUpdate token from a screen."""
    try:
        nodes = ((screen or {}).get("componentTree") or {}).get("nodes")
        for node in nodes or []:
            if node.get("testId") != "continue-button":
                continue
            on_press = node.get("buttonLike_onPress") or {}
            for sub in on_press.get("nodes", []) or []:
                if sub.get("effectType") == "CLCSRequestScreenUpdate":
                    return (sub.get("requestScreenUpdate_serverScreenUpdate")
                            or None)
    except Exception:
        return None
    return None


def extract_tv2_screen(html):
    """The entrypoint screen SSR-embedded in a /tv2 page.

    Returns {"server_state", "server_screen_update", "screen"} or None.
    This is exactly the screen the browser renders first (the SSR
    models.graphqlClcs cache holds the CLCSHookV2 result), so a submit
    built from it is the browser's own submit.
    """
    ctx = extract_react_context(html)
    try:
        cache = (((ctx or {}).get("models") or {}).get("graphqlClcs")
                 or {}).get("data") or {}
    except Exception:
        return None
    for key, val in cache.items():
        try:
            req = json.loads(key)
        except Exception:
            continue
        # NOTE: the cache key's "query" is the GraphQL FIELD name
        # ("clcsHookV2"), not the operation name ("CLCSHookV2").
        if req.get("query") != CLCS_HOOK_FIELD:
            continue
        variables = req.get("variables") or {}
        if variables.get("flowName") != CLCS_FLOW_NAME:
            continue
        screen = ((val or {}).get(CLCS_HOOK_FIELD) or {}).get(
            "result", {}).get("screen")
        if not screen or not screen.get("serverState"):
            continue
        update = _screen_update_from_screen(screen)
        if not update:
            continue
        return {"server_state": screen["serverState"],
                "server_screen_update": update,
                "screen": screen}
    return None


def _pin_field_error(screen):
    """The code field's error message on a screen, or None."""
    try:
        nodes = ((screen or {}).get("componentTree") or {}).get("nodes")
        for node in nodes or []:
            if node.get("componentType") != "CLCSInputPinCode":
                continue
            err = node.get("inputPinCode_initialErrorMessage") or {}
            if isinstance(err, dict) and err.get("value"):
                return err["value"]
    except Exception:
        return None
    return None


def _screen_visible_texts(screen):
    """Visible texts of a screen (headers, buttons), for classification."""
    texts = []
    try:
        nodes = ((screen or {}).get("componentTree") or {}).get("nodes")
        for node in nodes or []:
            plain = node.get("text_plainContent") or {}
            if isinstance(plain, dict) and plain.get("value"):
                texts.append(str(plain["value"]))
            label = node.get("buttonLike_label") or {}
            if isinstance(label, dict) and label.get("value"):
                texts.append(str(label["value"]))
    except Exception:
        pass
    return texts


def _classify_screen_update(result):
    """Verdict for a CLCSScreenUpdate mutation result.

    The wire result is ``{"status": ..., "screenUpdateType": ...,
    "screen": {...} | "effect": {...}}`` (data.result). Rules:
    - no result / GraphQL errors handled by the caller -> failed
    - status != "SUCCESS"                         -> failed
    - next screen is the code-entry screen again (or the pin field
      carries an error)                           -> invalid_code
    - next screen/effect says the TV is signed in / flow complete
                                                  -> success
    - anything else                               -> failed
    NOTE: status "SUCCESS" alone is NOT success — it only means the
    mutation ran. A dummy code returns SUCCESS + the same entry screen
    with the pin error "That code was incorrect" (verified live).
    Returns (classification, detail).
    """
    if not isinstance(result, dict) or not result:
        return "failed", "empty screen-update result"
    status = result.get("status")
    if status != "SUCCESS":
        return ("failed",
                f"screen-update status {status or '(none)'}")
    update_type = result.get("screenUpdateType")
    if update_type == "CLCSScreenUpdateNoResult":
        return "failed", "screen update returned no result"
    screen = result.get("screen") or {}
    view = (screen.get("loggingViewName") or "").strip()
    pin_err = _pin_field_error(screen)
    if pin_err:
        return "invalid_code", pin_err
    if view == "rendezvousCodeEntry":
        return ("invalid_code",
                "server returned the code-entry screen again — "
                "code was incorrect or expired")
    if update_type == "CLCSScreenUpdateEffect":
        effect = result.get("effect") or {}
        etype = str(effect.get("effectType") or "")
        blob = json.dumps(effect, default=str)
        if ("FlowComplete" in etype or "tvLoginSuccess" in blob
                or "TV_LOGIN_SUCCESS" in blob):
            return "success", f"flow effect: {etype or 'complete'}"
        return ("failed",
                f"screen-update effect {etype or '(unknown)'}")
    texts = " ".join(_screen_visible_texts(screen)).lower()
    if ("success" in view.lower() or "tvloginsuccess" in view.lower()
            or "tvloginsuccess" in texts.replace(" ", "")
            or "signed in" in texts or "start watching" in texts
            or "connected" in texts):
        return "success", f"success screen: {view or '(unnamed)'}"
    if view:
        return ("failed",
                f"unexpected next screen: {view}")
    return "failed", "screen update returned no next screen"


# ---------------------------------------------------------------- client
class NetflixClient:
    """Requests-only Netflix session: verify, read plan, activate a TV."""

    def __init__(self, cookies, session=None, timeout=30, proxies=None):
        self.cookies = dict(cookies or {})
        self.timeout = timeout
        self.session = session or requests.Session()
        if session is None and proxies:
            # A caller-supplied session keeps its own proxies.
            self.session.proxies.update(proxies)
        self.session.headers.update({
            "User-Agent": UA,
            "Accept": ("text/html,application/xhtml+xml,application/xml;"
                       "q=0.9,*/*;q=0.8"),
            "Accept-Language": "en-US,en;q=0.9",
        })
        jar = requests.cookies.RequestsCookieJar()
        for name, value in self.cookies.items():
            jar.set(name, value, domain=".netflix.com", path="/")
        self.session.cookies = jar
        # X-Netflix.* platform headers read from a live /tv2 page
        # (uiVersion etc.); {} until a page has been read.
        self._ab_headers = {}

    def _get(self, url, timeout=None):
        if timeout is None:
            timeout = self.timeout
        # One retry: TLS / proxy hiccups are transient, and a single
        # failed GET must not lose a live account in a batch check.
        for attempt in range(2):
            try:
                resp = self.session.get(url, timeout=timeout)
                return resp
            except Exception as exc:
                if attempt == 0:
                    log.warning("GET %s failed: %s — retrying once",
                                url, type(exc).__name__)
                    time.sleep(1)
                    continue
                log.warning("GET %s failed: %s", url, type(exc).__name__)
                return None

    def check_session(self):
        """Verify the session is alive and read account details.

        Returns {alive, detail, plan, country, email, next_billing,
        profiles, name}. Never raises on a dead session — it reports it.
        """
        resp = self._get(BROWSE_URL)
        if resp is None:
            # Transport failure (both attempts timed out / connection
            # failed) — the session was NOT proven dead. Report it
            # as a network error so the caller never counts a
            # network outage as a dead cookie.
            return {"alive": False,
                    "detail": "browse page unreachable — network error, "
                              "not proof the session is dead",
                    "network_error": True,
                    "plan": None, "country": None, "email": None,
                    "next_billing": None, "profiles": [], "name": None}
        final_url = getattr(resp, "url", "") or ""
        body = resp.text or ""
        if "login" in final_url.lower() or resp.status_code in (401, 403):
            return {"alive": False,
                    "detail": "session dead — redirected to login",
                    "plan": None, "country": None, "email": None,
                    "next_billing": None, "profiles": [], "name": None}
        low = body.lower()
        if not any(m.lower() in low for m in _ALIVE_MARKERS):
            return {"alive": False,
                    "detail": ("browse page loaded but no signed-in "
                               "markers found — session likely dead"),
                    "plan": None, "country": None, "email": None,
                    "next_billing": None, "profiles": [], "name": None}
        info = {"alive": True, "detail": "session alive"}
        acc = self._get(ACCOUNT_URL)
        if acc is not None and acc.status_code == 200:
            info.update(parse_account_page(acc.text or ""))
        else:
            info.update({"plan": None, "country": None, "email": None,
                         "next_billing": None, "profiles": [], "name": None})
        return info

    def load_activation_page(self):
        """Load the activation page and parse its form (no code submitted).

        Returns {ok, form, url, detail}. ``form`` is None when the form
        cannot be determined (activation_form_unknown on submit).
        """
        for url in (ACTIVATE_URL, ACTIVATE_ALT_URL):
            resp = self._get(url)
            if resp is None:
                continue
            if "login" in (getattr(resp, "url", "") or "").lower():
                return {"ok": False, "form": None, "url": url,
                        "detail": "not signed in — redirected to login"}
            form = parse_activation_form(resp.text or "", url)
            if form is not None:
                return {"ok": True, "form": form, "url": url,
                        "detail": "activation form found"}
        return {"ok": False, "form": None, "url": ACTIVATE_URL,
                "detail": "activation form could not be determined "
                          "from the live page"}

    def get_devices(self):
        """Devices on the account (from /YourAccount).

        Returns [{name, esn, most_recent_download}] or [] when the
        page is unavailable. The TV registers its own ESN here when
        it links — this is the hard proof of activation.
        """
        resp = self._get(ACCOUNT_URL)
        if resp is None or resp.status_code != 200:
            return []
        return parse_devices(resp.text or "")

    def verify_tv_linked(self, before_esns, timeout_s=30, poll_s=5):
        """Poll the devices list until a NEW device appears (the TV).

        Returns (linked, devices). A device counts as the TV when its
        ESN was not in before_esns.
        """
        import time
        deadline = time.time() + timeout_s
        while True:
            devices = self.get_devices()
            new = [d for d in devices
                   if d.get("esn") not in (before_esns or set())]
            if new:
                return True, devices
            if time.time() >= deadline:
                return False, devices
            time.sleep(poll_s)

    def deep_capture(self):
        """Full account capture: /YourAccount + /browse profile names.

        Returns the parse_account_page dict plus the browse-page
        profile names (the account page only carries the current
        profile). Cookie values are never included.

        The two page fetches run in parallel: they are independent
        (browse proves liveness + profile names, account carries
        plan/billing/payment), and sequential fetches were the whole
        cost of a single-session check (~2.8s per page, ~5.8s total).
        Both use the client's session — concurrent GETs on one
        session are safe here (urllib3 pools are thread-safe and
        http.cookiejar guards its jar with a lock; the requests only
        read, and the cookies dict is the source of truth anyway).
        Parsing still runs in order, so the result is identical to
        the sequential version.
        """
        info = {"alive": False, "detail": "session dead"}
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            browse_fut = ex.submit(self._get, BROWSE_URL)
            acc_fut = ex.submit(self._get, ACCOUNT_URL)
            resp = browse_fut.result()
            acc = acc_fut.result()
        browse_profiles = []
        if resp is not None and resp.status_code == 200:
            final = getattr(resp, "url", "") or ""
            body = resp.text or ""
            if ("login" not in final.lower()
                    and any(m.lower() in body.lower()
                            for m in _ALIVE_MARKERS)):
                info = {"alive": True, "detail": "session alive"}
                browse_profiles = parse_profiles_from_browse(body)
        if acc is not None and acc.status_code == 200:
            parsed = parse_account_page(acc.text or "")
            info.update(parsed)
            # The account page only carries the current profile; the
            # browse page has ALL profile names — it wins.
            if browse_profiles:
                info["profiles"] = browse_profiles
                info["name"] = browse_profiles[0]
            # A browse timeout must not hide a live account: the
            # account page only renders plan/email for a signed-in
            # session (a login page parses to all-None), so an
            # email or plan here proves the session is alive even
            # when /browse never answered.
            if not info.get("alive") and (parsed.get("email")
                                          or parsed.get("plan")):
                info["alive"] = True
                info["detail"] = "session alive"
        if resp is None and acc is None:
            # Both page fetches failed at the transport level — the
            # session was NOT proven dead.
            info = {"alive": False,
                    "detail": "account pages unreachable — network "
                              "error, not proof the session is dead",
                    "network_error": True}
        return info

    def get_nftoken(self):
        """Mint an nftoken for this session (see fetch_nftoken)."""
        return fetch_nftoken(self.cookies, self.session,
                             timeout=self.timeout)

    def argo_capture(self):
        """Full capture from ONE Argo call + the web pages.

        The Argo response carries the account fields (email, plan,
        billing, payment, phone, ...); the web pages add what Argo
        lacks: profile NAMES (browse gate) and devices (/YourAccount).
        Returns {"alive", "nftoken": {...} | None, "argo": {...},
        "web": {...}} — no cookie values, no raw token in the
        "argo" part (the links live under "nftoken" only).
        """
        res = self.get_nftoken()
        out = {"alive": False, "detail": "session dead",
               "nftoken": None, "argo": {}, "web": {},
               "network_error": bool(res.get("network_error"))}
        if not res.get("ok"):
            out["detail"] = res.get("detail", "nftoken mint failed")
            return out
        out["alive"] = True
        out["detail"] = "session alive (Argo mint succeeded)"
        out["nftoken"] = {"expires": res.get("expires"),
                          "expires_text": res.get("expires_text"),
                          "links": build_nftoken_links(res["token"])}
        out["argo"] = res.get("account") or {}
        web = self.deep_capture()
        if web.get("alive"):
            out["web"] = {k: web.get(k) for k in
                          ("profiles", "name", "devices", "plan",
                           "country", "email", "next_billing")}
        return out

    def get_auth_url(self):
        """The session's authURL (needed to bind the TV code on /tv2).

        Pulled from the account page, falling back to the home page.
        Returns the decoded authURL string or None. The value itself
        is never logged.
        """
        for url in (ACCOUNT_URL, "https://www.netflix.com/"):
            resp = self._get(url)
            if resp is None or resp.status_code != 200:
                continue
            auth = extract_auth_url(resp.text or "")
            if auth:
                return auth
        return None

    def _graphql_clcs(self, operation, persisted_id, variables, action):
        """One CLCS GraphQL call (POST /graphql, persisted query).

        Body: {"operationName", "variables",
               "extensions":{"persistedQuery":{"version":102,"id":...}}}.
        Headers mirror the browser's Shakti client: ui-flavor akira,
        clientType akira, clcs bucket high, client.context {"action"},
        operation-name, plus the X-Netflix.* platform headers read
        from a live /tv2 page (uiVersion etc.) when available.
        Returns (http_status, parsed_json_dict) or (None, None) on a
        transport failure. Never logs cookie/token values.
        """
        headers = {
            "User-Agent": UA,
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
            "content-type": "application/json",
            "x-netflix.context.ui-flavor": "akira",
            "X-Netflix.Request.Originating.Url": TV2_URL,
            "X-Netflix.clientType": "akira",
            "x-netflix.request.client.context":
                json.dumps({"action": action}),
            "x-netflix.request.clcs.bucket": "high",
            "x-netflix.context.operation-name": operation,
            "Origin": TV2_ORIGIN,
            "Referer": TV2_REFERER,
        }
        for key, val in (self._ab_headers or {}).items():
            headers.setdefault(key, str(val))
        headers.setdefault("X-Netflix.uiVersion",
                           CLCS_UI_VERSION_FALLBACK)
        body = {"operationName": operation, "variables": variables,
                "extensions": {"persistedQuery":
                               {"version": 102, "id": persisted_id}}}
        try:
            resp = self.session.post(CLCS_GRAPHQL_URL, headers=headers,
                                     json=body, timeout=self.timeout)
        except Exception as exc:
            log.warning("CLCS %s failed: %s", operation,
                        type(exc).__name__)
            return None, None
        try:
            data = resp.json()
        except Exception:
            return resp.status_code, {}
        if not isinstance(data, dict):
            return resp.status_code, {}
        return resp.status_code, data

    def load_tv2_entrypoint(self):
        """Load the TV code-entry screen (serverState + submit token).

        Primary: GET /tv2 and read the SSR-embedded screen — exactly
        what the browser renders first (also refreshes the X-Netflix.*
        platform headers). Fallback: the CLCSHookV2 GraphQL mutation
        with the loginWeb flow. Returns {"server_state",
        "server_screen_update", "source"} or None when neither yields
        a usable screen.
        """
        page = self._get(TV2_URL)
        if page is not None and page.status_code == 200:
            html = page.text or ""
            self._ab_headers = extract_ab_headers(html) or {}
            screen = extract_tv2_screen(html)
            if screen:
                screen["source"] = "ssr"
                return screen
        status, data = self._graphql_clcs(
            CLCS_HOOK_OP, CLCS_HOOK_ID,
            {"locale": CLCS_LOCALE, "flowName": CLCS_FLOW_NAME,
             "parameters": [
                 {"name": "growthAction",
                  "value": {"stringValue": "INITIATE_USER_JOURNEY"}},
                 {"name": "fromTv", "value": {"booleanValue": True}}]},
            CLCS_FLOW_NAME)
        if status is None or not isinstance(data, dict):
            return None
        result = ((data.get("data") or {}).get(CLCS_HOOK_FIELD)
                  or {}).get("result") or {}
        screen = result.get("screen") or {}
        if (result.get("entrypointResultType") != "CLCSEntrypointScreen"
                or not screen.get("serverState")):
            return None
        update = _screen_update_from_screen(screen)
        if not update:
            return None
        return {"server_state": screen["serverState"],
                "server_screen_update": update,
                "screen": screen, "source": "hook"}

    def submit_tv2_code(self, code, screen):
        """Submit the TV code via the CLCSScreenUpdate GraphQL mutation.

        ``screen`` is a load_tv2_entrypoint() dict. The payload is the
        browser's own submit: {format:"HTML", imageFormat:"PNG",
        locale:"en-US", serverState, serverScreenUpdate,
        inputFields:[{name:"rendezvousCode",
        value:{stringValue:<code>}}]}.
        Returns (classification, detail, result_dict_or_None,
        http_status_or_None). The wire result lives at data.result
        (the gateway unwraps the single root field); data.errors
        means the call itself was rejected.
        """
        variables = {
            "format": "HTML", "imageFormat": "PNG",
            "locale": CLCS_LOCALE,
            "serverState": screen["server_state"],
            "serverScreenUpdate": screen["server_screen_update"],
            "inputFields": [{"name": "rendezvousCode",
                             "value": {"stringValue": code}}],
        }
        status, data = self._graphql_clcs(
            CLCS_UPDATE_OP, CLCS_UPDATE_ID, variables, "Submitted")
        if status is None:
            return ("unavailable", "GraphQL request failed "
                    "(network error)", None, None)
        if not isinstance(data, dict):
            return ("failed", "non-JSON GraphQL response", None, status)
        errors = data.get("errors")
        if errors:
            first = errors[0] if isinstance(errors, list) else errors
            msg = ""
            if isinstance(first, dict):
                msg = str(first.get("message") or "")
            return ("failed",
                    f"GraphQL error: {msg or 'unknown'}", None, status)
        result = (data.get("data") or {}).get("result")
        if result is None:
            result = ((data.get("data") or {}).get(CLCS_UPDATE_FIELD)
                      or {}).get("result")
        cls, detail = _classify_screen_update(result)
        return cls, detail, result, status

    def activate(self, code):
        """Submit a TV activation code via the CLCS GraphQL path.

        Flow: check the session -> snapshot devices -> load the
        code-entry screen (SSR page first, CLCSHookV2 fallback) ->
        CLCSScreenUpdate with the code -> classify the NEXT screen
        (a success screen vs the code-entry screen with a pin error)
        -> verify the TV in the devices list. ok=True is reported
        ONLY when the TV actually appears in the devices list.

        Classifications: success | invalid_code (server says the code
        wasn't right) | failed (no success signal / unexpected screen)
        | needs_signin | no_entrypoint (no usable code-entry screen)
        | success_unverified (code accepted but no new device appeared
        within 30s) | unavailable.
        """
        if not isinstance(code, str):
            return {"ok": False, "classification": "invalid_code",
                    "detail": "code must be 8 digits"}
        code = re.sub(r"[\s\-]", "", code.strip())
        if not CODE_RE.match(code):
            return {"ok": False, "classification": "invalid_code",
                    "detail": "code must be exactly 8 digits"}
        session = self.check_session()
        if not session.get("alive"):
            return {"ok": False, "classification": "needs_signin",
                    "detail": session.get("detail", "session dead")}
        before = {d.get("esn") for d in self.get_devices()}
        entry = self.load_tv2_entrypoint()
        if not entry:
            return {"ok": False, "classification": "no_entrypoint",
                    "detail": ("no usable TV code-entry screen — the "
                               "CLCS hook and the SSR page both failed")}
        cls, detail, result, status = self.submit_tv2_code(code, entry)
        screen_view = None
        if isinstance(result, dict):
            screen_view = ((result.get("screen") or {})
                           .get("loggingViewName"))
        evidence = {"status": status, "location": None,
                    "screen": screen_view,
                    "entrypoint_source": entry.get("source")}
        if cls != "success":
            return {"ok": False, "classification": cls,
                    "detail": detail, **evidence}
        linked, devices = self.verify_tv_linked(before)
        if linked:
            new = [d for d in devices if d.get("esn") not in before]
            return {"ok": True, "classification": "success",
                    "detail": "TV activated and linked — new device on "
                              "the account",
                    "tv": new, **evidence,
                    "account": {k: session.get(k) for k in
                                ("plan", "country", "email", "name")}}
        return {"ok": False, "classification": "success_unverified",
                "detail": ("Netflix accepted the code (" + detail + ") "
                           "but no new TV appeared in the devices list "
                           "within 30s — the TV may still pick it up, "
                           "or it is polling a different code"),
                **evidence}
