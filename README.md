<p align="center">
  <img src="https://raw.githubusercontent.com/KC3BZU/telegram-network-doctor/main/assets/networkdoctor-logo.png" alt="Network Doctor logo: a bush baby in a white coat with a head mirror and an Ethernet-cable stethoscope" width="200">
</p>

<h1 align="center">Network Doctor</h1>

<p align="center"><b>A Telegram bot your household can ask "why won't this load?",<br>
that checks your Pi-hole and network and answers in plain words.</b></p>

<p align="center">
  <a href="https://github.com/KC3BZU/telegram-network-doctor/releases"><img src="https://img.shields.io/github/v/release/KC3BZU/telegram-network-doctor?style=flat-square&color=2bb3a0" alt="Release"></a>
  <a href="https://github.com/KC3BZU/telegram-network-doctor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/KC3BZU/telegram-network-doctor/ci.yml?style=flat-square&label=build" alt="Build"></a>
  <a href="https://hub.docker.com/r/kc3bzu/telegram-network-doctor"><img src="https://img.shields.io/docker/pulls/kc3bzu/telegram-network-doctor?cacheSeconds=3600&style=flat-square&color=2bb3a0&logo=docker&logoColor=white" alt="Docker pulls"></a>
  <a href="https://github.com/KC3BZU/telegram-network-doctor/pkgs/container/telegram-network-doctor"><img src="https://img.shields.io/badge/ghcr.io-kc3bzu%2Ftelegram--network--doctor-2bb3a0?style=flat-square&logo=github" alt="GHCR"></a>
  <img src="https://img.shields.io/badge/arch-amd64%20%7C%20arm64-555555?style=flat-square" alt="amd64 | arm64">
  <a href="https://github.com/KC3BZU/telegram-network-doctor/blob/main/LICENSE"><img src="https://img.shields.io/github/license/KC3BZU/telegram-network-doctor?cacheSeconds=86400&style=flat-square&color=555555" alt="MIT license"></a>
</p>

A Pi-hole makes the whole house faster and quieter, until a link in an email won't open, a
shopping app shows a blank screen, or the smart TV can't sign in. Then someone has to work out
whether the Pi-hole is the cause, which of a dozen domains the app touched was blocked, and
whether allowing it is a good idea. That someone is usually the one person who set it up.

Network Doctor is a small container that turns that into a chat. Anyone you allow can message
the bot in Telegram, in their own words, and it:

- **Finds out whether the network is the cause.** It reads Pi-hole's recent queries for their
  device, checks which list blocks a domain, compares Pi-hole's DNS answer with an unfiltered
  resolver, and tests whether the site itself is up.
- **Answers plainly**: "Yes, the Pi-hole is blocking it, here's why" or "No, the site itself
  is down", with what to do next.
- **Proposes the fix, and waits for a tap.** When the Pi-hole is the cause and the domain is
  needed, it sends an allowlist proposal with **Allow** / **Cancel** buttons to the person who
  asked. Nothing changes until they tap Allow. Every change gets an **Undo** button.
- **Optionally checks your self-hosted services**: "is Jellyfin down?" checks the app
  directly, through your reverse proxy, and its container, and spots a stuck proxy.

It uses Claude (the Anthropic API, or a [provider of your choice](#model-providers)) to reason over a fixed set of read-only tools.

<table>
<tr>
<td width="33%" valign="top"><img src="https://raw.githubusercontent.com/KC3BZU/telegram-network-doctor/main/docs/blocked.png" alt="Asking why a newsletter link won't open; the bot finds the blocked click-tracking domain and proposes an allowlist entry with Allow and Cancel buttons"></td>
<td width="33%" valign="top"><img src="https://raw.githubusercontent.com/KC3BZU/telegram-network-doctor/main/docs/not-blocked.png" alt="Asking whether the network blocks a weather site; the bot finds the site itself is down"></td>
<td width="33%" valign="top"><img src="https://raw.githubusercontent.com/KC3BZU/telegram-network-doctor/main/docs/services.png" alt="Asking whether Jellyfin is down; the bot finds a stuck reverse proxy, then a health alert for another service"></td>
</tr>
<tr>
<td valign="top"><b>Blocked.</b> It finds the domain behind the problem, explains the trade-off,
and proposes the fix for a tap.</td>
<td valign="top"><b>Not the network.</b> It says so, with evidence, instead of anyone
allowlisting things at random.</td>
<td valign="top"><b>Home services.</b> Optional checks of your self-hosted apps, containers
and other services' health.</td>
</tr>
</table>

<sub>Mock-ups built from the bot's real message formats, with made-up devices, domains and
numbers (<a href="https://github.com/KC3BZU/telegram-network-doctor/blob/main/docs/make_screenshots.py">docs/make_screenshots.py</a>).</sub>

## At a glance

| | |
|---|---|
| **What it is** | Self-hosted Telegram bot for Pi-hole troubleshooting: a household member asks why a site or app won't load, and it checks Pi-hole, DNS and the site with Claude, then answers in plain words |
| **Image** | `ghcr.io/kc3bzu/telegram-network-doctor` (also `kc3bzu/telegram-network-doctor` on Docker Hub), amd64 and arm64 |
| **Needs** | Pi-hole v6, a Telegram bot token, and an Anthropic API key, or Amazon Bedrock, OpenAI, Ollama or another OpenAI-compatible server |
| **What it can change** | Pi-hole allowlist entries only, and only after the person who asked taps Allow. Every change has an Undo button. `ALLOWLIST_CHANGES=0` turns changes off |
| **What it can't do** | Restart or reconfigure anything, reach the Docker socket, or fetch private addresses. It opens no ports |
| **Privacy** | `PROVIDER_DETAIL=minimal` (the default) replaces addresses with aliases before results reach the model ([Privacy](#privacy)) |
| **Cost** | Estimated and capped per day: $1.00 by default |
| **Supply chain** | Every runtime package pinned with hashes, base image and GitHub Actions pinned by digest, images built in CI with SBOM and provenance attestations, runs as a non-root user. Model calls go through [galago-kit](https://github.com/KC3BZU/galago-kit) |
| **Start here** | [Usage](#usage) for a compose file, [Configuration](#configuration) for every setting, [SECURITY.md](SECURITY.md) to report a problem |

## What it can and can't do

The bot's tools, all read-only except the last:

| Tool | What it does |
|---|---|
| `recent_queries` | Recent (blocked) Pi-hole queries grouped by domain, for one device or all. Filters run inside Pi-hole and the log is paged (up to 10 pages of 1000 rows); the result says how much of the window was examined and flags `partial` when the cap was reached first. |
| `why_blocked` | Which allow/deny entries and blocklist lines match a domain, plus its last 24 h of queries. |
| `dns_lookup` | The same name through Pi-hole, an optional unfiltered LAN resolver (your router), and a public resolver. |
| `website_check` | Does a public site answer? Resolved through public DNS, so Pi-hole is bypassed. Public addresses only. |
| `list_devices`, `pihole_status`, `list_allowlist` | Who is on the network, whether blocking is on, what's already allowed. |
| `service_status` | *Optional.* The services you list in `services.yaml`, directly and through your reverse proxy (certificate checked), plus host load and memory. |
| `container_status` | *Optional.* State, health, restarts, exit code and OOM kills of your containers, from a tiny helper container. |
| `propose_allowlist_change` | Sends a proposal with Allow / Cancel buttons. **Changes nothing by itself.** |

How it behaves:

- **Only people you list can use it**, and only in private chats. Anyone else is ignored (their
  Telegram ID is logged, so you can add them).
- **Pi-hole changes need a person.** A proposal goes to the person who asked, in their private
  chat, and only their tap on that message counts (anyone else gets "Not yours."). It says which
  Pi-hole groups it affects: a new entry goes into the Default group, and a removal shows the
  entry's groups and whether it is enabled. Allow works for an hour. Before applying, and again
  before Undo, the bot re-reads the entry and refuses if someone changed it in the meantime.
  An applied change goes into Pi-hole with the comment `network-doctor: <who>: <why>`, is
  written to `/data/audit.jsonl`, gets an Undo button (for a week) that puts the entry back
  exactly as it was (groups, enabled state, comment), and the other allowed users get an FYI.
  Once Pi-hole has taken a change it stays recorded as done even if the audit write or the
  Telegram message fails; tapping again shows the outcome and never repeats the change. Set `ALLOWLIST_CHANGES=0` and the bot only names the
  entry that would fix it.
- **It can't restart, reconfigure or reach anything else.** It never gets the Docker socket,
  checks only the service URLs in your `services.yaml`, and won't fetch private addresses with
  `website_check`. It can't see your router's settings or the devices themselves.
- **Cost is capped.** Each question's token use and estimated cost go to `/data/usage.jsonl`;
  once the day's estimate passes `DAILY_BUDGET_USD` the bot says so and stops until midnight.
  `/usage` shows today's spend.

Chat commands: `/new` (fresh conversation), `/usage`, `/help`.

> Network Doctor is a helper, not a security product. Language models make mistakes; it asks
> before every change so a person stays in charge of what the Pi-hole lets through.

## Requirements

- **Pi-hole v6** (it uses the v6 REST API), reachable from the container.
- An **Anthropic API key** ([console.anthropic.com](https://console.anthropic.com)). Set a spend
  limit there too. Or another model provider: Claude in Amazon Bedrock, OpenAI, or a local model
  in Ollama or another OpenAI-compatible server ([Model providers](#model-providers)).
- A **Telegram bot** from [@BotFather](https://t.me/BotFather). Give it the
  [logo](https://raw.githubusercontent.com/KC3BZU/telegram-network-doctor/main/assets/networkdoctor-logo.png)
  with BotFather's `/setuserpic` if you like.
- Docker on amd64 or arm64 (a Raspberry Pi, a NAS or any small server).

## Images and tags

| Registry | Image |
|---|---|
| GitHub Container Registry | `ghcr.io/kc3bzu/telegram-network-doctor` |
| Docker Hub | `kc3bzu/telegram-network-doctor` |

Both carry the same multi-arch images; pulling a tag picks the right one for your machine.

| Architecture | Available |
|---|:---:|
| x86-64 (`linux/amd64`) | ✅ |
| arm64 (`linux/arm64`, e.g. Raspberry Pi 4/5, Apple silicon, many NAS boxes) | ✅ |

| Tag | Description |
|---|---|
| `latest` | Newest release. |
| `X.Y.Z`, `X.Y` | A specific release, or the newest patch of a minor version. Pin one of these if you'd rather update deliberately. |
| `edge` | Built from the `main` branch on every commit. May break. |

## Usage

### 1. Get the credentials

- **Telegram bot token**: message [@BotFather](https://t.me/BotFather), `/newbot`.
- **Pi-hole password**: in Pi-hole, *Settings > Web interface / API > Configure app password*.
  An app password is best: you can revoke it without changing your login. (Pi-hole without a
  password: leave it empty.)
- **Anthropic API key**: [console.anthropic.com](https://console.anthropic.com) > API keys.
  (Or see [Model providers](#model-providers) for Bedrock, OpenAI and Ollama.)
- **Who may use it**: Telegram numeric user IDs, from [@userinfobot](https://t.me/userinfobot).
  Or start with `TELEGRAM_ALLOWED_USERS` empty, have each person message the bot, and read
  their IDs from the log (`docker logs network-doctor | grep IGNORED`).

### 2. Run it

#### docker compose (recommended)

Paste this into a new `compose.yaml`, or as a service in an existing stack (the one with your
Pi-hole works well), and fill in the blanks:

```yaml
services:
  network-doctor:
    image: ghcr.io/kc3bzu/telegram-network-doctor:latest   # or kc3bzu/telegram-network-doctor:latest
    container_name: network-doctor
    restart: unless-stopped
    environment:
      - TZ=Etc/UTC                       # the daily budget resets at local midnight
      - ANTHROPIC_API_KEY=
      - TELEGRAM_BOT_TOKEN=
      - TELEGRAM_ALLOWED_USERS=          # e.g. 123456789:Sam,987654321:Robin
      - PIHOLE_URL=http://pihole         # Pi-hole's web address as this container sees it
      - PIHOLE_PASSWORD=                 # an app password from Pi-hole's settings
      # - LAN_DNS=192.168.1.1            # optional: your router, to compare unfiltered answers
      # - ALLOWLIST_CHANGES=0            # only explain fixes, never offer to apply them
    volumes:
      - network-doctor-data:/data        # usage and audit logs
      # - ./config:/config:ro            # optional: services.yaml, network.md
    read_only: true                      # optional hardening; the app needs none of
    tmpfs:                               # these privileges
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true

volumes:
  network-doctor-data:
```

- **`PIHOLE_URL`**: `http://pihole` works when Pi-hole is a service called `pihole` on the
  same Compose network. Pi-hole elsewhere on your LAN: `http://192.168.1.5` (its IP, plus
  `:port` if its web server isn't on 80). Pi-hole on this Docker host with host networking:
  `http://host.docker.internal` plus `extra_hosts: ["host.docker.internal:host-gateway"]`.
  HTTPS with Pi-hole's self-signed certificate: add `PIHOLE_VERIFY_TLS=0`.
- **DNS queries** go to the host in `PIHOLE_URL` on port 53, or to `PIHOLE_DNS` if set. If
  lookups through Pi-hole time out, Pi-hole may only answer its local subnet: allow the
  container's network under *Settings > DNS > Interface settings*.
- **Secrets out of the compose file**: put them in an `.env` file and use `env_file: .env`, or
  use `ANTHROPIC_API_KEY_FILE=/run/secrets/anthropic_api_key` style variables with Docker
  secrets. See [Configuration](#configuration).

Prefer files you can diff against updates? The repo has a commented
[`docker-compose.yaml`](https://github.com/KC3BZU/telegram-network-doctor/blob/main/docker-compose.yaml)
(including the optional container-status helper) and
[`.env.example`](https://github.com/KC3BZU/telegram-network-doctor/blob/main/.env.example):

```sh
curl -fsSLO https://raw.githubusercontent.com/KC3BZU/telegram-network-doctor/main/docker-compose.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/KC3BZU/telegram-network-doctor/main/.env.example
chmod 600 .env
```

#### docker cli

```sh
docker run -d \
  --name=network-doctor \
  --restart=unless-stopped \
  -e TZ=Etc/UTC \
  -e ANTHROPIC_API_KEY=... \
  -e TELEGRAM_BOT_TOKEN=... \
  -e TELEGRAM_ALLOWED_USERS=123456789:Sam \
  -e PIHOLE_URL=http://192.168.1.5 \
  -e PIHOLE_PASSWORD=... \
  -v network-doctor-data:/data \
  --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges \
  ghcr.io/kc3bzu/telegram-network-doctor:latest
```

### 3. First run

`docker logs -f network-doctor` shows the bot's name, the tools it offers, and whether the
Pi-hole API answered (`Pi-hole API OK at ...`). Then message the bot "is the network blocking
example.com?". While it works, one status message shows its plan and a line per check; the
answer follows as a new message.

The image has a Docker `HEALTHCHECK` (the Telegram loop is alive).

## Optional extras

### Tell it about your network

A few plain sentences make answers much better: which DNS servers the router hands out, what
devices are called, what is only reachable at home. Put them in `/config/network.md` (mount
a folder at `/config`) or in `NETWORK_NOTES`. They go to the model with every question. See
[`examples/network.md`](https://github.com/KC3BZU/telegram-network-doctor/blob/main/examples/network.md).

### Check your self-hosted services

List them in `/config/services.yaml` and the bot gains `service_status`:

```yaml
# proxy_ip: 192.168.1.5        # optional: connect to the reverse proxy here for every proxy_url
services:
  - name: jellyfin
    what: Jellyfin media server
    url: http://192.168.1.5:8096/health                 # the app itself
    proxy_url: https://jellyfin.home.example.com/health # the address people use
    containers: [jellyfin]
```

Each service can have `url` (checked directly), `proxy_url` (checked through your reverse
proxy, certificate verified; redirects to a login page count as answering), `containers`, and
`verify_tls: false` for self-signed certificates. When several proxied sites accept
connections but never answer while the apps answer directly, the bot names a stuck reverse
proxy outright. Full example:
[`examples/services.yaml`](https://github.com/KC3BZU/telegram-network-doctor/blob/main/examples/services.yaml).

### Container status

The bot never gets the Docker socket. Instead, an optional helper container
(`docker:29.10.1-cli`, pinned by digest; no network, read-only socket) writes `docker ps` plus a few `docker inspect` fields (state, health,
restarts, exit code, OOM kill; no environment variables, mounts or logs) to a shared volume
every 30 s, and the bot reads that. The helper is in the repo's
[`docker-compose.yaml`](https://github.com/KC3BZU/telegram-network-doctor/blob/main/docker-compose.yaml),
commented out: uncomment it, the `status` volume and the bot's `status:/status:ro` mount.

### Watch other services' health

Some tools fail quietly by design. `HEALTH_WATCH=name:/path/to/health.json` (comma-separated)
watches JSON health files like `{"ok": false, "problems": ["..."], "ts": 1767225600}` and
sends **one** Telegram message when one stays unhealthy for `HEALTH_ALERT_MINUTES`, and one
more when it recovers. A file whose `ts` stops updating for 15 minutes counts as not running.
Delivery is tracked per recipient in `health_watch.json` in the data volume: if Telegram doesn't
accept a message for someone, only they get it retried (after 1, 2, 5 and 10 minutes, then every
30, for up to 6 hours), also across restarts. The recovery message goes only to people who got the
alert; anyone whose alert never arrived before the service recovered gets neither.
[plex-ratingguard](https://github.com/KC3BZU/plex-ratingguard) writes such a file; mount its
data volume read-only and point `HEALTH_WATCH` at `health.json`.

## Updating

```sh
docker compose pull network-doctor && docker compose up -d network-doctor
docker image prune   # optional: remove the old image
```

With `docker run`: `docker pull` the image, then `docker rm -f network-doctor` and run the
same command again. Logs live in `/data`, so nothing is lost. Changes are listed in
[CHANGELOG.md](https://github.com/KC3BZU/telegram-network-doctor/blob/main/CHANGELOG.md) and on
the [releases page](https://github.com/KC3BZU/telegram-network-doctor/releases).

## Configuration

Every setting is an environment variable. Credentials can also come from a file named by
`NAME_FILE` (e.g. `PIHOLE_PASSWORD_FILE=/run/secrets/pihole_password`), or a Docker secret
mounted at `/run/secrets/<name in lower case>`.

| Credential | Required | |
|---|---|---|
| `ANTHROPIC_API_KEY` | with `anthropic` (default) | |
| `OPENAI_API_KEY` | with `openai` | |
| `LLM_API_KEY` | some `openai-compatible` servers | Also accepted in place of the two above. |
| `AWS_BEARER_TOKEN_BEDROCK`, or `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (+ `AWS_SESSION_TOKEN`) | with `bedrock` | A Bedrock API key, or IAM credentials. `AWS_PROFILE` also works. |
| `TELEGRAM_BOT_TOKEN` | yes | From @BotFather. |
| `PIHOLE_PASSWORD` | if Pi-hole has one | An app password is best. |

| Setting | Default | |
|---|---|---|
| `TELEGRAM_ALLOWED_USERS` | | `id:Name,id:Name`. Everyone else is ignored and their ID logged. |
| `PIHOLE_URL` | `http://pihole` | Pi-hole's web address; `/api` is added. |
| `PIHOLE_VERIFY_TLS` | `1` | `0` for Pi-hole's self-signed HTTPS certificate. |
| `PIHOLE_DNS` | `PIHOLE_URL`'s host | Where to send DNS queries for Pi-hole: `ip` or `ip:port`. |
| `LAN_DNS` | | An unfiltered resolver to compare with, usually the router. Also used to name devices by reverse DNS. Empty = skip. |
| `PUBLIC_DNS` | `1.1.1.1` | Public resolver for comparisons and `website_check`. |
| `LOCAL_DOMAINS` | | Extra local DNS suffixes (comma-separated, e.g. `corp.example,home`) whose names are never sent to `PUBLIC_DNS`. |
| `ALLOWLIST_CHANGES` | `1` | `0` = never propose Pi-hole changes; only name the fix. |
| `NOTIFY_OTHERS` | `1` | Tell the other allowed users when someone applies or undoes a change. |
| `LLM_PROVIDER` | `anthropic` | `anthropic`, `bedrock`, `openai`, `openai-compatible` or `ollama` ([Model providers](#model-providers)). |
| `LLM_MODEL` (or `MODEL`) | `claude-sonnet-5-5` | `claude-opus-5-5` for the hardest puzzles, `claude-haiku-5-5` for the cheapest. Another provider's model name with another provider. |
| `LLM_BASE_URL` | `http://ollama:11434/v1` for `ollama` | Server address for `openai-compatible` (required) and `ollama`. |
| `AWS_REGION` | | Bedrock region, e.g. `us-east-1`. |
| `EFFORT` | `medium` | `low`, `medium` or `high`. Empty = don't send one (OpenAI models without reasoning). Ignored by OpenAI-compatible servers. |
| `FALLBACKS` | `default` | Server-side model fallback when the model is overloaded (Claude API only; it stays within Anthropic). Empty = off. |
| `DAILY_BUDGET_USD` | `1.00` | Estimated daily spend cap, checked before every model request. |
| `MODEL_PRICES` | | Prices for models not in the built-in table, e.g. `my-model=1.25/10` (USD per million input/output tokens; optional third and fourth values for cache reads and writes). Comma-separated. `my-model=ceiling` counts a model at the highest known rate; `my-model=free` counts its tokens as free (a server of your own that the bot can't tell is on your network). A configured `MODEL` with no price stops startup. |
| `MAX_TOOL_ROUNDS` | `12` | Tool rounds per question before it must answer. |
| `MAX_CONCURRENT_TURNS` | `4` | Questions answered at once; more wait up to 10 s, then get "busy". |
| `IDLE_RESET_MINUTES` | `30` | A chat forgets the conversation after this long. |
| `CONTEXT_RESET_TOKENS` | `80000` | ...or once it grows past this. |
| `NETWORK_NOTES` | | Plain-text notes about your network for the model. |
| `NETWORK_NOTES_FILE` | `/config/network.md` | Same, from a file. Both are used if both exist. |
| `SERVICES_FILE` | `/config/services.yaml` | Services for `service_status`. Missing = tool off. |
| `STATUS_DIR` | `/status` | The container-status helper's volume. Not mounted = tool off. |
| `HEALTH_WATCH` | | `name:/path/health.json,...` health files to watch. |
| `HEALTH_ALERT_MINUTES` | `60` | How long unhealthy before the one message. |
| `HEALTH_ALERT_USERS` | all allowed users | Telegram IDs that get health messages. |
| `DATA_DIR` | `/data` | |
| `PROVIDER_DETAIL` | `minimal` | What tool results the model gets: `minimal` replaces addresses with aliases and drops comments, `full` sends them unchanged (see [Privacy](#privacy)). |
| `LOG_LEVEL` | `INFO` | `DEBUG` adds message content to the log (see [Privacy](#privacy)). |
| `TZ` | `Etc/UTC` | |

Plain `http://` for `PIHOLE_URL` is fine on a trusted home LAN; `https://` works too, with
certificate checks unless `PIHOLE_VERIFY_TLS=0`. Pi-hole API requests carry the password or
session ID, so they never follow redirects: they can't be sent on to another host or
downgraded to `http://`. Point `PIHOLE_URL` at the final address, with the right scheme and
port (e.g. `https://192.168.1.5` if Pi-hole redirects HTTP to HTTPS): a redirect shows up as
an error naming both addresses.

Spend figures are estimates from token counts, priced per model from a built-in table of
Anthropic rates (the `pricing` module of [galago-kit](https://github.com/KC3BZU/galago-kit)) or `MODEL_PRICES`. When server-side fallback hands a
question to another model, `/data/usage.jsonl` gets a line per attempt, each charged at the
rate of the model that ran it, and `/usage` splits the day by model. A fallback model with no
known price is charged at the highest known rate and logged. The Anthropic Console has the
real bill.

### Model providers

Anthropic is the default and the most tested. The bot never fails over from one provider to
another, so questions and check results only go where `LLM_PROVIDER` says.

| `LLM_PROVIDER` | Spend |
|---|---|
| `anthropic` | built-in prices |
| `bedrock` (Claude in Amazon Bedrock) | built-in Claude prices for the global endpoint; regional endpoints cost 10% more, so set `MODEL_PRICES` |
| `openai` (Responses API) | set `MODEL_PRICES` |
| `openai-compatible` (vLLM, LM Studio, llama.cpp, OpenRouter, ...) | free on your own network, else set `MODEL_PRICES` |
| `ollama` | free |

- On Bedrock the Claude names work as they are (`claude-sonnet-5-5` is sent as
  `anthropic.claude-sonnet-5-5`). Server-side fallback is a Claude API feature and is off there.
- The bot needs a model that calls tools. With `openai-compatible` and `ollama` it asks the
  model to call a test tool at startup and refuses to start if it doesn't, or if `LLM_MODEL` is
  still a Claude model. A server that can't be reached is only logged.
- A server counts as on your own network when its address is a private or loopback IP, a
  Docker service name, or ends in `.local`, `.lan`, `.internal` or `.home.arpa`. Free models
  still have `MAX_TOOL_ROUNDS` and the per-request token limit.
- With a local model nothing the bot learns leaves your network except the Telegram chat and
  the public DNS and website checks. Small models make weaker diagnoses than Claude.

Ollama on the same Docker network (no cloud key needed):

```yaml
    environment:
      LLM_PROVIDER: ollama
      LLM_BASE_URL: http://ollama:11434/v1
      LLM_MODEL: qwen3:14b
```

Claude in Amazon Bedrock with a Bedrock API key (in `.env`):

```sh
LLM_PROVIDER=bedrock
AWS_REGION=us-east-1
AWS_BEARER_TOKEN_BEDROCK=        # Bedrock console > API keys
```

## Privacy

To diagnose, the bot sends the question, your network notes, and the results of the checks it
runs to the model provider: the Anthropic API by default (Anthropic doesn't train on API data
by default), or the one you set ([Model providers](#model-providers)); with a local model they
stay on your network. Telegram sees the
chat. Apart from the public resolver and website checks below, nothing else leaves your
network, and the container opens no ports (it long-polls Telegram).

`PROVIDER_DETAIL` decides how much of each check result the model gets. All of it passes
through one function, `minimize()` in `app/tools.py`.

`full` sends every result as the tool returns it: client IP addresses, exact times to the
second, comments on Pi-hole allow, deny and blocklist entries, blocklist URLs as configured,
and why_blocked's last 15 queries row by row.

`minimal` (the default) keeps what a diagnosis needs: the domain names, device names (from
Pi-hole or reverse DNS, so "my phone" still works), block status, CNAMEs, counts, rcodes and
resolver answers. In every result, everywhere:

- IP addresses (IPv4 and IPv6, also inside text such as DNS answers and error messages) become
  aliases that stay the same for the chat: `device-N` for a LAN or other non-public address,
  `public-N` for an internet address. The model can pass `device-N` back as `recent_queries`'
  `client`, and the bot puts the address back before asking Pi-hole. The resolvers you set
  (`PIHOLE_URL`'s host, `PIHOLE_DNS`, `LAN_DNS`, `PUBLIC_DNS`) are named by role: `pihole`
  (or `pihole-dns` when DNS goes to another address), `lan-dns`, `public-dns`. The only
  addresses kept are `0.0.0.0`, `::`, `127.0.0.1` and `::1`: they are Pi-hole's block answers
  and identify nothing.
- MAC addresses become `[mac]`, and times lose their seconds (`2026-12-06 14:03`).

And per tool:

| Tool | `minimal` sends |
|---|---|
| `recent_queries` | Per domain and status: count, last seen, CNAME, and up to 5 device names or aliases (`clients_total` when there are more). At most 40 groups, the newest; `groups_total` and `matching_rows` still count everything. Scan coverage and notes as in `full`. |
| `why_blocked` | Matching allow and deny entries (list, entry, enabled) without their comments; matching blocklists (entry, enabled, URL without query string or user info) without their comments; the last 24 hours' queries grouped like `recent_queries` instead of 15 raw rows (no client IP, reply type or seconds). |
| `list_devices` | Up to 30 devices, most recently active first: names, address aliases, vendor, last query time, query count; `devices_total` when there are more. |
| `list_allowlist` | Up to 100 entries: kind, entry, enabled, date added, without comments; `allowlist_total` when there are more. |
| `dns_lookup` | Each resolver by role, rcode, time, answers with addresses as aliases (the same address gets the same alias across resolvers, so they can be compared), EDE codes, `looks_blocked`. |
| `website_check` | As in `full` (status, redirect scheme and host, TLS, timings), with the public address as an alias. |
| `pihole_status` | As in `full` (counts only), times to the minute. |
| `service_status`, `container_status` | As in `full`, with addresses in your service URLs and errors as aliases and times to the minute. |

Your network notes (`NETWORK_NOTES`, `NETWORK_NOTES_FILE`) are sent as you wrote them in both
modes: write there only what you want the model to know. The question itself is sent as typed.

The public resolver (`PUBLIC_DNS`, Cloudflare's 1.1.1.1 by default) receives the names that
`dns_lookup` compares and that `website_check` resolves. It never receives local or private
names: single-label names (`nas`), names under `.local`, `.lan`, `.home.arpa`, `.internal`,
`.localhost` or any suffix in `LOCAL_DOMAINS`, and reverse-lookup names of private addresses.
For those, `dns_lookup` asks only Pi-hole (and `LAN_DNS`) and says the public resolver was
skipped, and `website_check` refuses. `website_check` drops a URL's query string and fragment
before it connects, so they are not sent to the site, logged or shown to the model; it returns
only the status, the redirect's scheme and host (no path or query), the TLS version, issuer and
expiry, and timings, never raw response headers.

The container log (`docker logs`) at the default `LOG_LEVEL=INFO` has tool names, how long
each took, whether it worked and how big the result was, token counts and spend, the length
of each reply, and audit actions with their proposal number. It leaves out domains, device
names and IPs, people's names, tool arguments and output, and reply text. An ignored sender
is logged by Telegram ID only. `LOG_LEVEL=DEBUG` adds all of that content back for
troubleshooting; turn it off again afterwards. `/data/audit.jsonl` and `/data/usage.jsonl`
always keep their full records (who, what, and why).

## Building locally

```sh
git clone https://github.com/KC3BZU/telegram-network-doctor && cd telegram-network-doctor
docker build -t network-doctor:local .
pip install --require-hashes --no-deps -r requirements.lock && pip install pytest
python -m pytest tests   # offline tests
```

Runtime dependencies are listed in `requirements.txt` and locked, with hashes, in
`requirements.lock`, which the image installs from. After changing `requirements.txt`, regenerate
the lock with [uv](https://docs.astral.sh/uv/):
`uv pip compile requirements.txt --universal --python-version 3.15 --generate-hashes -o requirements.lock`.
GitHub Actions and the Python base image are pinned by digest; Dependabot proposes weekly updates.

Issues and pull requests are welcome.

## License

[MIT](https://github.com/KC3BZU/telegram-network-doctor/blob/main/LICENSE)

The Network Doctor logo was generated with OpenAI image generation. Any copyright the project
author holds in the logo is licensed under this repository's MIT License. See
[assets/LOGO-PROVENANCE.md](https://github.com/KC3BZU/telegram-network-doctor/blob/main/assets/LOGO-PROVENANCE.md).
