# wan-allowlist-updater: small, credential-free image.
# Credentials are never baked in; they are bind-mounted read-only at
# runtime from a host secrets directory (see compose.example.yml).
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir "cryptography>=42,<47"

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin updater \
    && mkdir -p /state /run/secrets \
    && chown updater:updater /state

COPY --chmod=644 updater.py /app/updater.py
RUN chmod 755 /app && chmod 644 /app/updater.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    STATE_DIR=/state \
    SECRETS_DIR=/run/secrets \
    INTERVAL_SEC=300

USER 10001:10001
VOLUME ["/state"]

HEALTHCHECK --interval=60s --timeout=10s --start-period=30s --retries=3 \
    CMD ["python3", "/app/updater.py", "--healthcheck"]

ENTRYPOINT ["python3", "/app/updater.py"]
