# Base image pinned by multi-arch index digest (amd64 + arm64); Dependabot keeps it current.
FROM python:3.14.10-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
LABEL org.opencontainers.image.title="telegram-network-doctor" \
      org.opencontainers.image.description="A Telegram bot that tells your household why a site or app won't load at home, using Pi-hole and Claude" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data
# requirements.lock pins every runtime package, direct and transitive, with hashes.
COPY requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir --require-hashes --no-deps -r /app/requirements.lock \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin doctor \
 && mkdir -p /data && chown 10001:10001 /data && chmod 700 /data
COPY app/ /app/
USER 10001:10001
WORKDIR /app
VOLUME /data
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s \
  CMD python -c "import os,sys,time; sys.exit(time.time()-os.path.getmtime('/tmp/heartbeat') > 150)"
ENTRYPOINT ["python", "/app/bot.py"]
