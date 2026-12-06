# syntax=docker/dockerfile:1
FROM alpine:3.21

# Pin a 1Password CLI version with --build-arg OP_VERSION=v2.30.3, or leave
# empty to resolve the latest release at build time.
ARG OP_VERSION=

RUN set -eux; \
    apk add --no-cache ca-certificates openssl python3 curl unzip; \
    case "$(apk --print-arch)" in \
        x86_64)  op_arch=amd64 ;; \
        aarch64) op_arch=arm64 ;; \
        *) echo "unsupported architecture: $(apk --print-arch)" >&2; exit 1 ;; \
    esac; \
    op_version="${OP_VERSION}"; \
    if [ -z "${op_version}" ]; then \
        op_version="v$(curl -fsSL https://app-updates.agilebits.com/check/1/0/CLI2/en/2.0.0/N \
            | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)"; \
    fi; \
    echo "installing 1Password CLI ${op_version} (${op_arch})"; \
    curl -fsSLo /tmp/op.zip \
        "https://cache.agilebits.com/dist/1P/op2/pkg/${op_version}/op_linux_${op_arch}_${op_version}.zip"; \
    unzip -q -d /usr/local/bin /tmp/op.zip; \
    rm -f /tmp/op.zip; \
    chmod 0755 /usr/local/bin/op; \
    addgroup -S onepassword-cli; \
    chgrp onepassword-cli /usr/local/bin/op; \
    chmod g+s /usr/local/bin/op; \
    adduser -D -u 10001 backup; \
    addgroup backup onepassword-cli

COPY backup.py /usr/local/bin/backup.py
RUN chmod 0555 /usr/local/bin/backup.py

# op writes its config/cache under $HOME; /tmp is always writable.
ENV HOME=/tmp

USER backup
ENTRYPOINT ["python3", "/usr/local/bin/backup.py"]
