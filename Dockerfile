# Sentinel-NHI deployment image: dashboard (default) or scheduler
# (compose overrides the command). Python 3.12 matches requirements.txt,
# whose pins were verified locally on 3.12.
#
# Honest status: built, compose-upped and /health-smoke-tested
# 2026-12-23 on the development VM via podman-compose (vfs storage,
# host-network override, keyring disabled — workarounds that VM
# needs; Docker is not installed there and its bridge networking is
# broken). The verify build mounted the VM egress-proxy CA and set
# PIP_CERT so pip could verify PyPI through the proxy — the only
# deviation, and it does not change this file. Note: podman's
# default OCI image format silently drops HEALTHCHECK ("HEALTHCHECK
# is not supported for OCI image format"); build with
# `--format docker` under podman if you need the image-level
# healthcheck (compose defines its own, so compose health is
# unaffected). Docker / compose on a real deployment host are still
# untested: build and smoke-test there first — see README
# "Deployment (Docker)".
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SENTINEL_NHI_DATA=/data \
    SENTINEL_NHI_PROFILE=none \
    SENTINEL_NHI_REGION=ap-southeast-2

WORKDIR /app

# Dependencies first so code changes do not bust the pip layer.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Non-root runtime user, created before the COPY below so the package
# can be chowned to it. COPY preserves source permissions, and a
# checkout with restrictive modes (e.g. 660) would otherwise leave
# /app unreadable to the runtime user (verified 2026-12-23: the
# container failed with PermissionError on sentinel_nhi/__init__.py).
# /data is the named-volume mount point; creating it owned by the
# runtime user makes a fresh named volume writable.
RUN groupadd --system --gid 10001 sentinel \
    && useradd --system --uid 10001 --gid sentinel --no-create-home sentinel \
    && mkdir -p /data \
    && chown sentinel:sentinel /data

# Application package only: tests/, docs/ and client-onboarding/ are
# excluded via .dockerignore and are not copied into the image.
COPY --chown=sentinel:sentinel sentinel_nhi ./sentinel_nhi

USER sentinel

EXPOSE 8791

# /health is unauthenticated by design (status only, no data). The
# Host header is 127.0.0.1, which the app's TrustedHost allowlist
# always permits, regardless of SENTINEL_NHI_ALLOWED_HOSTS.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8791/health', timeout=4)"]

# Dashboard by default. Inside the container it must bind 0.0.0.0;
# compose publishes it on the host's 127.0.0.1 only (see
# docker-compose.yml) — put TLS in front before any wider exposure.
CMD ["python", "-m", "sentinel_nhi", "--host", "0.0.0.0", "--port", "8791"]
