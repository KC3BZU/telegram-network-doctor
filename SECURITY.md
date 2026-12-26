# Security policy

## Supported versions

Only the newest release (the `latest` image tag) gets fixes. Update with
`docker compose pull network-doctor && docker compose up -d network-doctor`.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's
[Security tab](https://github.com/KC3BZU/telegram-network-doctor/security) and choose
**Report a vulnerability**. Don't open a public issue for a security problem.

## What Network Doctor can reach

- **Pi-hole v6**, with the password you give it: reads, and allowlist changes only after the
  person who asked taps Allow. Every change can be undone.
- **DNS**: Pi-hole, an optional LAN resolver and a public resolver.
- **Public websites**, for the website check. Private addresses are refused.
- **Your services** (optional): only the URLs in `services.yaml`, and container state from a
  small helper container. The bot never gets the Docker socket.
- **Telegram**: only listed users, only in private chats. The container opens no ports.
- **The model provider** you configure: the question, your network notes and check results,
  minimized by default (see [Privacy](README.md#privacy)).

Requests that carry the Pi-hole password or session never follow redirects. Credentials can
come from files or Docker secrets instead of environment variables. The container runs as a
non-root user and works with a read-only root filesystem and all capabilities dropped.

## Supply chain

- Runtime packages are pinned with hashes in `requirements.lock`, and the image installs only
  from it.
- The Python base image and every GitHub Action are pinned by digest; Dependabot proposes
  updates weekly.
- Images are built by GitHub Actions for amd64 and arm64 with SBOM and provenance attestations.
