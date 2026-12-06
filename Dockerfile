FROM python:3.14-slim
LABEL org.opencontainers.image.title="telegram-network-doctor" \
      org.opencontainers.image.description="A Telegram bot that tells your household why a site or app won't load at home, using Pi-hole and Claude" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin doctor \
 && mkdir -p /data && chown 10001:10001 /data && chmod 700 /data
COPY app/ /app/
USER 10001:10001
WORKDIR /app
VOLUME /data
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s \
  CMD python -c "import os,sys,time; sys.exit(time.time()-os.path.getmtime('/tmp/heartbeat') > 150)"
ENTRYPOINT ["python", "/app/bot.py"]
