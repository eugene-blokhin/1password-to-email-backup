# syntax=docker/dockerfile:1
FROM python:3.12-slim

# Pin a 1Password SDK version with --build-arg ONEPASSWORD_SDK_VERSION=x.y.z,
# or leave empty for the latest release.
ARG ONEPASSWORD_SDK_VERSION=

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# openssl provides the CLI used for encryption; the 1Password Python SDK needs
# glibc >= 2.32 and OpenSSL 3, which Debian ships.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends openssl ca-certificates; \
    rm -rf /var/lib/apt/lists/*; \
    if [ -n "${ONEPASSWORD_SDK_VERSION}" ]; then \
        pip install "onepassword-sdk==${ONEPASSWORD_SDK_VERSION}"; \
    else \
        pip install onepassword-sdk; \
    fi

COPY backup.py /usr/local/bin/backup.py
RUN chmod 0555 /usr/local/bin/backup.py

RUN useradd --create-home --uid 10001 opbackup
USER opbackup
ENV HOME=/home/opbackup

ENTRYPOINT ["python", "/usr/local/bin/backup.py"]
