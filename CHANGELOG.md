# Changelog

All notable changes to Network Doctor (telegram-network-doctor). Versions follow
[semantic versioning](https://semver.org); each release is a `vX.Y.Z` tag with images on GHCR
and Docker Hub.

## Unreleased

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
