# Changelog

All notable changes to Network Doctor (telegram-network-doctor). Versions follow
[semantic versioning](https://semver.org); each release is a `vX.Y.Z` tag with images on GHCR
and Docker Hub.

## 0.5.0 (2026-12-08)

- `MODEL_PRICES` can mark a model instead of pricing it: `model=ceiling` counts it at the
  highest known rate (startup is allowed), and `model=free` counts its tokens as free, for a
  server of your own the bot can't tell is on your network.
- OpenAI web searches are now counted at $0.01 each, like Anthropic's. Before, they were free in
  the budget.

## 0.4.0 (2026-12-06)

- New `PROVIDER_DETAIL` setting, default `minimal`: tool results sent to the model replace IP
  addresses with stable per-chat aliases (`device-3`, `public-1`, `pihole`), drop MAC addresses,
  seconds and Pi-hole entry comments, group `why_blocked`'s query rows, and cap long lists.
  Domain and device names stay. This changes what existing installs send; set
  `PROVIDER_DETAIL=full` for the previous behaviour. See the README's Privacy section. (#6)
- Model calls now go through a small provider layer (`app/providers.py`) with Anthropic as the
  only and default backend. Settings, caching, effort and server-side fallback are unchanged;
  this prepares for OpenAI-compatible endpoints and Ollama (#12).
- Spend is metered per billed attempt at the rate of the model that ran it. Before, every request
  was priced at `MODEL`'s rate, so a request that server-side fallback handed to another model
  was priced wrongly and its declined attempt wasn't counted. Prices now cover every current
  Claude model, with per-model cache-read rates (#14).
- New model providers (#13): Claude in Amazon Bedrock (`LLM_PROVIDER=bedrock`), OpenAI
  (`openai`, Responses API), and any OpenAI-compatible server (`openai-compatible` with
  `LLM_BASE_URL`, or the `ollama` preset). Anthropic stays the default and `MODEL` keeps
  working; `LLM_MODEL` takes precedence. There is no failover between providers (#14). See
  [Model providers](README.md#model-providers).
- Startup refuses a provider that can't run the bot: a missing credential or region, a Claude
  model left in place for another provider, or a local model that doesn't call tools. Models
  on your own network cost nothing in the budget. `EFFORT=` (empty) sends no effort.
- Provider credentials (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `LLM_API_KEY`, AWS secrets) are
  now kept out of the logs along with the Telegram token.
- New `MODEL_PRICES` setting for models outside the built-in table. A `MODEL` with no price
  stops startup with a message, since the budget couldn't be enforced (#14).
- `usage.jsonl` records the provider, the model that ran and, after a fallback, the model that
  was requested; `/usage` splits the day by model when more than one ran (#14).
- Tool arguments that aren't a JSON object are refused before any tool runs, and error replies
  say "model API" rather than "Claude API".

## 0.3.0 (2026-12-06)

- Local and private names (single-label, `.local`, `.lan`, `.home.arpa`, `.internal`,
  `.localhost`, new `LOCAL_DOMAINS` suffixes, reverse names of private addresses) are no longer
  sent to the public resolver: `dns_lookup` says it skipped it and `website_check` refuses.
  `website_check` drops the URL's query string and fragment and returns diagnostic fields
  (status, redirect scheme and host, TLS issuer and expiry, timings) instead of raw header
  text; `status_line`, `location`, `server`, `cf-ray` and `content-type` are replaced by
  `status`, `redirect`, `behind_cloudflare` and `content_type`. (part of #6)
- `recent_queries` asks Pi-hole to filter by time window, domain, client IP and blocked status,
  and pages through the query log (at most 10 pages of 1000 rows) instead of filtering one
  fixed batch locally. Results report the span actually examined, rows and pages read, and
  `partial: true` with a note when the cap was hit before the window was covered.
  `matching_rows` (rows that matched) is now separate from `groups_returned` (domain groups
  shown); `matching_queries` is gone. (#9)
- Health watch: delivery of the alert and the recovery message is tracked per recipient. A
  recipient Telegram didn't accept is retried with backoff (1 to 30 min, up to 6 hours, across
  restarts) without repeating it to the others; the recovery message goes only to people who got
  the alert. Existing `health_watch.json` files are read as before. (#10)

## 0.2.0 (2026-12-06)

Security and correctness fixes from a review of 0.1. Existing installs: read the changes below
before upgrading; behaviour that people see changed.

- Service status: a direct check that gets an HTTP 5xx now reports the service as down
  (reachable but failing), the same rule the reverse-proxy check already used. 4xx and
  redirects still count as up. A failing app no longer counts as healthy in the stuck-proxy
  diagnosis. Results carry a new `reachable` field. (#11)
### Fixed

- Approval buttons only work for the person the proposal was made for, on the message it was
  sent as; anyone else gets "Not yours." Callback data uses a random proposal id instead of a
  counter. (#2)
- Undo of a removal restores the entry exactly (groups, enabled state, comment) instead of
  re-adding it enabled for the Default group. Proposals show the real scope (the Default group
  for new entries; the entry's groups and state for removals). Allow and Undo re-read the entry
  and refuse if it changed since, instead of overwriting someone else's change. (#3)
- Once Pi-hole accepts a change it is recorded as done before the audit line and Telegram
  messages are written; a failure there no longer makes a retry repeat the change. A repeated
  tap reports the saved outcome and retries a failed audit write or message edit. A Pi-hole
  write that errors is checked against the current entry before deciding whether it took. (#7)
- Pi-hole API requests (the password login and requests carrying the session ID) no longer
  follow redirects. Python's default would re-send the session header to the new address,
  even another host or plain `http://`. A redirect is now an error naming both addresses; set
  `PIHOLE_URL` to the final address. Website and service checks are unchanged.
- The daily budget is checked before every model request, not once per message: each request
  first reserves its worst-case cost and settles to the real cost afterwards, so a long
  question or several chats at once can overshoot the cap by one request at most. At most
  `MAX_CONCURRENT_TURNS` (default 4) questions run at once; past that the bot says it's busy. (#8)

### Changed

- The log no longer contains domains, device names or IPs, people's names, tool arguments or
  output, or reply text at the default level: tool lines show name, duration, outcome and
  result size. `LOG_LEVEL=DEBUG` brings the detail back. (#6)
- Build inputs are pinned: workflow actions by commit SHA, the Python base image by digest,
  and runtime dependencies (direct and transitive) with hashes in `requirements.lock`.
  Dependabot proposes weekly updates. (#1)
- Optional status helper in `docker-compose.yaml` pinned to `docker:29.10.1-cli` by digest.

## 0.1.0 (2026-12-06)

First public release.

- Telegram bot that answers "is our network blocking X?" with Claude and read-only tools:
  recent Pi-hole queries per device, which list blocks a domain, DNS through Pi-hole vs an
  unfiltered LAN resolver vs a public resolver, and a public website check that bypasses
  Pi-hole.
- Allowlist proposals with Allow / Cancel buttons; nothing changes without a tap. Applied
  changes are commented in Pi-hole, written to an audit log, can be undone, and other allowed
  users get an FYI. `ALLOWLIST_CHANGES=0` turns proposals off.
- Live progress message per question: the plan, one line per check, and notes.
- Pi-hole v6 API with password or app-password login and automatic session renewal.
- Optional: self-hosted service checks from `services.yaml` (direct and through a reverse
  proxy, with stuck-proxy detection), container status from a socket-isolated helper,
  watching other services' health files, and free-text network notes for the model.
- Daily spend cap, usage log, credentials from env, `*_FILE` or Docker secrets, Docker
  healthcheck, multi-arch images (amd64, arm64).
