# Render migration plan — Nexa checker bot (pilot)

Repo: https://github.com/abotayehaboabdmohmad-ship-it/nexa-checker-bot
(public, `main` branch; deployed from this repo via `render.yaml`.)

## 1. What is in the repo

Runtime files (all secret-scanned before upload; no token, password,
cookie or key is committed):

- `bot.py` — entrypoint (`python bot.py`), python-telegram-bot polling
- `checker.py`, `tvlogin.py` — Netflix check / TV-login flows
- `apple.py`, `crunchy.py`, `maxtv.py`, `plex.py`, `primevideo.py`,
  `spotify.py`, `surfshark.py` — per-service checkers
- `cookiefile.py`, `proxyconf.py`, `uiformat.py`, `vpscheck.py` — helpers
- `netflix.py` — vendored copy of `~/workspace/netflix-activate/netflix.py`
  (session checking reused by `bot.py`/`checker.py`/`tvlogin.py`).
  Those modules insert the absolute path
  `/home/hatch/workspace/netflix-activate` into `sys.path` first, but
  `bot.py` also inserts the project dir, so the vendored copy at the
  repo root resolves on Render with **no code changes**.
- `requirements.txt` — `python-telegram-bot>=22`, `requests>=2.31`
  (everything else the code imports is stdlib)
- `.env.example`, `README.md`, `render.yaml`, `.gitignore`, this file

Excluded on purpose: `.env` / `config.env` (token), `.venv`,
`__pycache__`, `logs/`, `logs_bot.log`, `results_*.txt`,
`valid_192_*.txt`, `netflix_valid_*.zip` (user cookie results),
`proxy_pool.json` / `proxy_pool.log`, `emoji_assets/`,
`tests/`, `vps/run_check.py` (VPS-side runner, stays on the VPS),
`run.sh`, `watch_nf.sh`, `proxy_scraper.py`, `run_proxy_scraper.sh`,
`NOTES.md` (internal dev notes).

## 2. SQLite -> Postgres assessment

**Finding: there is nothing to migrate for this bot.**

- No file in the checker bot imports `sqlite3`; there is no
  `database.py` and no `.db` file. (Verified by grep over all
  project `.py` files, excluding `.venv`.)
- The bot keeps no persistent state at all. Its own docstring says:
  "Files are checked read-only; nothing is stored after the run."
  The TV-login "stock" is per-run: results + a valid ZIP are sent
  to the admin in Telegram, then the temp dir is discarded.
- So: **no SQLite-specific SQL exists here** — no `?` placeholders
  to rewrite, no `INSERT OR REPLACE`, no `AUTOINCREMENT`, no
  schema to port.

The managed Postgres declared in `render.yaml` (`nexa-db`, starter)
is therefore **not connected to by the checker bot**. It is
provisioned now so the later bots (Nexa selling bot, RP redeemer —
both DO use SQLite) can share one database; their migration is
separate work, not part of this pilot.

## 3. Recommended approach for the later bots (selling / RP)

Not assessed against their code yet — this is the plan to follow
when their turn comes:

- Use `psycopg[binary]` (psycopg 3) and a small DB layer that
  replaces the `sqlite3` calls, rather than a compatibility shim:
  a shim hides dialect differences until they leak at runtime.
- Mechanical translations to expect: `?` placeholders -> `%s`;
  `INSERT OR REPLACE` -> `INSERT ... ON CONFLICT (...) DO UPDATE`;
  `INTEGER PRIMARY KEY AUTOINCREMENT` -> `GENERATED ALWAYS AS IDENTITY`
  (or `SERIAL`); `PRAGMA` statements -> drop; SQLite's loose
  typing / `json` text columns -> `JSONB` where it matters.
- Migrate data with a one-off export/import script (SQLite dump ->
  Postgres `COPY`), and keep the SQLite file as a rollback until
  the Render service is proven live.

## 4. Render runtime notes (checker pilot)

- **Secrets — dashboard only.** Set in the Render dashboard, never
  in the repo: `BOT_TOKEN` (the @NexaLoginn_bot token, from the
  vault / local `.env`). No other secret is needed to run.
- **VPS delegation is off on Render.** `vpscheck.py` delegates
  Netflix bulk checks to the VPS over SSH (`~/.ssh/id_ed25519`
  + `~/workspace/vps_proxy.py` ProxyCommand through the sandbox
  egress proxy). Neither exists on Render, so the SSH attempt
  fails and the bot falls back to local checking (built-in
  fallback). Recommended dashboard env var:
  `NF_CHECKER_VPS_DISABLE=1` — skips the SSH attempt entirely.
  To restore delegation later, the SSH private key must be added
  as a Render secret file and the ProxyCommand dropped (Render
  has no sandbox egress proxy; direct SSH may work).
- **Proxies.** `proxy_pool.json` is not shipped, so the bot runs
  direct (same as the sandbox today — the scraped pool has been
  empty). Optional dashboard env var: `CHECKER_PROXY`
  (a private proxy, `http(s)://user:pass@host:port`).
- **`7z` is not installed** in Render's native Python env, so
  `.rar` / `.7z` uploads return a clear error on Render
  (`cookiefile.py` checks `shutil.which("7z")`). `.zip` works
  (stdlib `zipfile`). If rar/7z support is wanted, add
  `p7zip-full` to the build (apt-get in `buildCommand`).
- **Logging goes to stdout** (`logging.basicConfig`, no file
  handler) — visible in Render's log stream.
- **Ephemeral disk is fine.** Results/captures are written to
  `tempfile.TemporaryDirectory` and sent via Telegram; nothing
  needs to persist between restarts.
- **`/src` degrades gracefully.** `_build_src_zip` skips files
  that are not on disk, so on Render it zips what is present
  (`bot.py`, modules, README, requirements) and omits
  `run.sh` / `watch_nf.sh` / `vps/run_check.py` / `tests/`.
  One gap: it looks for `netflix.py` only at the absolute
  sandbox path, so the vendored copy is not in the /src zip
  (optional follow-up: also include `./netflix.py` if present).
- **Python version.** Local venv is Python 3.12. Set
  `PYTHON_VERSION=3.12` in the dashboard to match (optional;
  Render's default should also work with
  `python-telegram-bot>=22`).

## 5. Dashboard steps remaining (not done by this pilot)

1. In Render, connect the GitHub account and create the Blueprint
   (or the Postgres + worker) from this repo.
2. Set env vars on the `nexa-checker` worker: `BOT_TOKEN`
   (required), `NF_CHECKER_VPS_DISABLE=1` (recommended),
   `CHECKER_PROXY` (optional), `PYTHON_VERSION=3.12` (optional).
3. Deploy, watch the logs for polling start, and send `/start`
   to @NexaLoginn_bot to confirm it answers from Render.
4. Only then stop the sandbox copy of the checker bot (avoid two
   pollers on the same token — Telegram allows one `getUpdates`
   consumer; the second gets a 409 conflict).
