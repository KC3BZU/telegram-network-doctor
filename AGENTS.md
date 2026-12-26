# AGENTS.md

Notes for coding agents (and people) working in this repository. To install or run Network
Doctor, use [README.md](README.md): [Usage](README.md#usage) has a compose file and
[Configuration](README.md#configuration) lists every setting.

## What this is

Network Doctor is a self-hosted Telegram bot. Household members ask why a site or app won't
load; it diagnoses with read-only checks of Pi-hole v6, DNS and the site, using a model
(Claude by default, through the `galago-kit` package), and proposes Pi-hole allowlist fixes
that apply only when the person who asked taps Allow.

## Layout

- `app/bot.py`: entry point, Telegram loop, the model conversation, proposals, Undo, budget.
- `app/tools.py`: the diagnostic tools (DNS, Pi-hole reads, website check) and `minimize()`,
  the one place that decides what a tool result sends to the model.
- `app/services.py`: optional checks of self-hosted services, containers and the host.
- `app/watch.py`: optional alerts from other services' health files.
- `app/system_prompt.md`: the model's instructions. `examples/`: sample network notes and
  `services.yaml`.
- `tests/`: offline tests; no Pi-hole, Telegram or API key needed.

## Commands

```sh
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes --no-deps -r requirements.lock && pip install pytest
python -m pytest -q tests
docker build -t network-doctor:local .
```

After changing `requirements.txt`, regenerate the lock (CI fails until it matches):
`uv pip compile requirements.txt --universal --python-version 3.15 --generate-hashes -o requirements.lock`

## Rules that must hold

- **Tools are read-only**, except `propose_allowlist_change`, which only sends a proposal.
- **A Pi-hole change needs the asker's tap**, in their private chat. Re-read the entry before
  applying and before Undo, and refuse if it changed. Never repeat a change on a second tap.
- **Every tool result passes through `minimize()`**, so `PROVIDER_DETAIL=minimal` holds.
- **`website_check` never fetches private addresses**, and the bot never gets the Docker socket.
- **Credentials never follow redirects.**
- **Spend is capped and never under-counted.** Unpriced models count at the highest known rate.
- Only listed Telegram users, only in private chats.
- New settings go in the README's Configuration table, `.env.example` and `CHANGELOG.md`.
- Releases (tags, GitHub releases, images) are the maintainer's: don't create them.
