# Changelog

All notable changes to Network Doctor (telegram-network-doctor). Versions follow
[semantic versioning](https://semver.org); each release is a `vX.Y.Z` tag with images on GHCR
and Docker Hub.

## Unreleased

- Service status: a direct check that gets an HTTP 5xx now reports the service as down
  (reachable but failing), the same rule the reverse-proxy check already used. 4xx and
  redirects still count as up. A failing app no longer counts as healthy in the stuck-proxy
  diagnosis. Results carry a new `reachable` field. (#11)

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
