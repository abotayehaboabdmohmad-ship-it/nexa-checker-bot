"""Cookie-file parsing for the Netflix checker bot.

Accepts many input formats and turns each into a list of Netflix
sessions, where a session is a plain ``{cookie_name: value}`` dict
with at least a ``NetflixId`` or ``SecureNetflixId``.

Supported inputs (a file path, or raw bytes + a filename):
  - .txt  Netscape export (one account) or raw header lines
          (``NetflixId=...; SecureNetflixId=...``), one session per
          line — a file may hold MANY sessions this way.
  - .json Cookie-Editor / EditThisCookie array export.
  - .zip  Any mix of the above as members (recursed one level).
  - .rar / .7z  Extracted with the system ``7z`` tool (p7zip reads
          Rar/Rar5 and 7z); the extracted members are parsed the
          same way. If ``7z`` is missing, a clear error is returned.

Limits: MAX_FILE_BYTES (100 MB) and MAX_SESSIONS (10000) keep a bad
upload from stalling the bot. Cookie values are never logged here.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile

MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_SESSIONS = 10000
ARCHIVE_EXTS = (".zip", ".rar", ".7z")

# A Netscape line: domain, flag, path, secure, expiry, name, value.
_NETSCAPE_RE = re.compile(
    r"^[^\s#]+\s+(?:TRUE|FALSE)\s+\S+\s+(?:TRUE|FALSE)\s+\d+\s+(\S+)\s+(\S.*)$"
)


def _is_netflix_session(cookies: dict) -> bool:
    return bool(cookies.get("NetflixId") or cookies.get("SecureNetflixId"))


def _split_sessions(cookie_pairs: list) -> list:
    """Group an ordered list of (name, value) pairs into sessions.

    A new session starts when a ``NetflixId`` is seen and the current
    session already has one — this handles both a single Netscape
    export (one NetflixId) and a raw file with one session per line
    (one NetflixId per line). Pairs that belong to no session yet
    (cookies before the first NetflixId) join the first session.
    """
    sessions: list = []
    current: dict = {}
    for name, value in cookie_pairs:
        if name == "NetflixId" and current.get("NetflixId"):
            sessions.append(current)
            current = {}
        current[name] = value
    if current:
        sessions.append(current)
    return [s for s in sessions if _is_netflix_session(s)]


def parse_cookies_text(text: str) -> list:
    """Parse text (Netscape lines and/or raw ``k=v; k=v`` lines).

    Returns a list of session dicts (possibly empty). Handles a
    whole file at once: Netscape lines and raw header lines may be
    mixed, and a file may contain many sessions.
    """
    pairs: list = []
    stripped = (text or "").strip()
    if not stripped:
        return []
    # JSON array export.
    if stripped.startswith("["):
        try:
            items = json.loads(stripped)
        except ValueError:
            items = None
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and item.get("name"):
                    pairs.append((str(item["name"]),
                                  str(item.get("value", ""))))
            return _split_sessions(pairs)
    # JSON object export ({name: value}).
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            for name, value in obj.items():
                if isinstance(value, str):
                    pairs.append((str(name), value))
            return _split_sessions(pairs)
    for raw in stripped.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("cookie:"):
            line = line.split(":", 1)[1].strip()
        m = _NETSCAPE_RE.match(line)
        if m:
            pairs.append((m.group(1), m.group(2).strip()))
            continue
        # Raw "k=v; k=v" line (possibly a whole session on one line).
        if "=" in line:
            for piece in line.split(";"):
                piece = piece.strip()
                if "=" in piece:
                    name, _, value = piece.partition("=")
                    name, value = name.strip(), value.strip()
                    if name and value:
                        pairs.append((name, value))
    return _split_sessions(pairs)


def _parse_member_bytes(data: bytes, name: str, depth: int) -> list:
    """Parse one archive member's bytes (txt/json, or nested archive)."""
    low = name.lower()
    if low.endswith(ARCHIVE_EXTS) and depth > 0:
        return parse_bytes(data, name, depth=depth - 1)
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return []
    return parse_cookies_text(text)


def _extract_with_7z(data: bytes, filename: str) -> list:
    """Extract a .rar/.7z (also .zip) with the system 7z tool."""
    seven = shutil.which("7z")
    if not seven:
        raise ValueError(
            "archive %s needs the 7z tool, which is not installed on "
            "this machine" % filename)
    with tempfile.TemporaryDirectory(prefix="nfchk-") as tmp:
        src = os.path.join(tmp, "in" + os.path.splitext(filename)[1])
        with open(src, "wb") as fh:
            fh.write(data)
        outdir = os.path.join(tmp, "out")
        proc = subprocess.run(
            [seven, "x", "-y", "-o" + outdir, src],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=120)
        if proc.returncode != 0:
            raise ValueError("could not extract archive %s "
                             "(7z exit %d)" % (filename, proc.returncode))
        sessions: list = []
        for root, _dirs, files in os.walk(outdir):
            for fname in sorted(files):
                path = os.path.join(root, fname)
                try:
                    with open(path, "rb") as fh:
                        blob = fh.read()
                except OSError:
                    continue
                sessions.extend(_parse_member_bytes(blob, fname, depth=1))
                if len(sessions) >= MAX_SESSIONS:
                    return sessions[:MAX_SESSIONS]
        return sessions


def parse_bytes(data: bytes, filename: str, depth: int = 1) -> list:
    """Parse uploaded bytes into Netflix sessions.

    ``filename`` decides the format (extension). Returns a list of
    session dicts (possibly empty). Raises ValueError on a corrupt
    archive or an oversize file.
    """
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("file is too big (max %d MB)"
                         % (MAX_FILE_BYTES // (1024 * 1024)))
    low = (filename or "").lower()
    if low.endswith(".zip"):
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            raise ValueError("could not open %s as a zip file" % filename)
        sessions: list = []
        for info in zf.infolist():
            if info.is_dir():
                continue
            try:
                blob = zf.read(info.filename)
            except (KeyError, zipfile.BadZipFile):
                continue
            sessions.extend(
                _parse_member_bytes(blob, info.filename, depth=depth))
            if len(sessions) >= MAX_SESSIONS:
                return sessions[:MAX_SESSIONS]
        return sessions
    if low.endswith((".rar", ".7z")):
        return _extract_with_7z(data, filename)
    # Plain text / json (extension unknown or .txt/.json).
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return []
    return parse_cookies_text(text)[:MAX_SESSIONS]


def parse_file(path: str) -> list:
    """Parse a cookie file on disk into Netflix sessions."""
    with open(path, "rb") as fh:
        data = fh.read()
    return parse_bytes(data, os.path.basename(path))
