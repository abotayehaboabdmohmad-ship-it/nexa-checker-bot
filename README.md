# Netflix Cookie Checker + NF Token Bot

A standalone Telegram bot that batch-checks Netflix cookie files and
mints nftoken login links — modelled on the "Saiyan NF Token Gen" bot.

## What it does

- **Batch check:** send a cookie file and the bot checks every Netflix
  session in it, fast (20 concurrent), with **one progress message**
  that is edited as it runs (`Checked: 45/140 — Hits: 30 — Failed: 2`).
  When done it edits the message to a **Batch Complete** summary and
  sends two files:
  - `results_<N>hits_<stamp>.txt` — one HIT block per live account
    (plan, price, country, email, phone last 4, member since, next
    billing, payment type + last 4, profiles, devices, cookie)
  - `cookies_<N>hits_<stamp>.txt` — `NetflixId=...` lines, hits only
- **NF Token:** `/nftoken` (or the button on `/start`), then send ONE
  cookie file. The bot mints a **fresh** nftoken and replies with the
  3 login links (PC / Phone / TV) + expiry. The delivered links are
  never opened here (opening one may consume the token). Tokens are
  short-lived — use them the same day.
- **TV Login:** `/tvlogin` (or the button on `/start`), then send a
  cookie file to load valid accounts, then send the 8-digit code
  from your TV (or just send the code — it is auto-detected — if
  accounts are already loaded from a check). The bot tries the
  accounts one by one (GraphQL submit, requests only, no browser)
  until one logs the TV in, and reports which account worked. A
  wrong/expired code is reported honestly — get a fresh code from
  the TV. The code is consumed by the first success, so the bot
  stops there (max 30 accounts per code).

## Accepted file formats

| Format | Notes |
|---|---|
| `.txt` | Netscape export, or raw `NetflixId=...; SecureNetflixId=...` lines — one session per line, many sessions per file |
| `.json` | Cookie-Editor / EditThisCookie array export |
| `.zip` | Any mix of the above as members |
| `.rar` / `.7z` | Extracted with the system `7z` tool (must be installed) |

Limits: 100 MB per upload, 10000 sessions max per file.

## Run

```bash
cp .env.example .env   # then put your @BotFather token in .env
./run.sh               # or: .venv/bin/python bot.py
```

`BOT_TOKEN` is read from the environment first, then from `.env`
next to `bot.py`. It is never hardcoded and never logged.

## Try without Telegram

```bash
.venv/bin/python bot.py --selftest <cookie-file> [--out DIR] [--concurrency 20]
```

Parses the file, runs the same batch check, prints progress, and
writes the results + cookies files to the output dir. A file with
fake/expired cookies will just report 0 hits — that still proves
the pipeline works.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

## How it works

Session checking is **reused**, not re-implemented: `checker.py`
imports `NetflixClient` from `~/workspace/netflix-activate/netflix.py`
(`check_session` for liveness, `deep_capture` for the full capture)
and `fetch_nftoken` / `build_nftoken_links` for tokens. TV login
(`tvlogin.py`) reuses the same client's `load_tv2_entrypoint` /
`submit_tv2_code` (CLCS GraphQL) and only adds the multi-account
loop plus the success rule: the next screen `loginLinkFromTvApproved`
means the TV signed in (verified live 2026-12-07); `invalid_code`
means the code was wrong/expired. The sync
client runs in worker threads under an asyncio semaphore.

Notes:
- The batch results file does **not** mint a token per hit (tokens
  expire within hours and minting one per hit would be slow); use
  `/nftoken` for login links on demand.
- Cookie values are never printed in logs or chat, except in the
  results/cookies files the owner asked for (their own sessions).
