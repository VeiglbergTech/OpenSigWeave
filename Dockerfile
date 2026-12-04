# Pin the CKEditor build stage to an exact Node/Alpine version; Dependabot tracks updates.
FROM node:26.13.1-alpine3.24 AS ckeditor

WORKDIR /build
COPY static/js/ckeditor-entry.js ./ckeditor-entry.js
COPY static/js/ ./static/js/
COPY static/css/ ./static/css/
COPY branding/logo.png ./logo.png
COPY scripts/build_frontend_assets.cjs ./build_frontend_assets.cjs
RUN npm install --prefix /tmp/ckeditor5 --no-save --no-package-lock \
        ckeditor5@49.1.0 esbuild@0.28.2 @alpinejs/csp@3.17.5 sharp@0.35.6 \
    && node /build/build_frontend_assets.cjs \
    && test -s /assets/ckeditor5.js && test -s /assets/ckeditor5.css

# Python 3.15.2 (2026-10-25 security release), Debian 13 / Trixie; multi-platform index digest.
FROM python:3.15.2-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

ARG OSW_RELEASE_TAG=""
ARG OSW_RELEASE_SHA=""
ENV OSW_RELEASE_TAG=${OSW_RELEASE_TAG} \
    OSW_RELEASE_SHA=${OSW_RELEASE_SHA}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Apply security updates available for the pinned Debian base image.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends age postgresql-client \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
# Upgrade the build-time package installer; it bundles third-party libraries.
# After installing all pinned dependencies, remove pip from the production
# filesystem. OpenSigWeave does not need a package installer at runtime.
RUN python -c 'import sys; assert sys.version_info[:3] == (3, 15, 2), sys.version' \
    && python -m pip install --no-cache-dir --upgrade pip==26.3 \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip check \
    && python -m pip uninstall -y pip \
    && test ! -d /usr/local/lib/python3.15/site-packages/pip

COPY . .
COPY --from=ckeditor /assets/ckeditor5.js /app/static/vendor/ckeditor5/49.1.0/ckeditor5.js
COPY --from=ckeditor /assets/ckeditor5.css /app/static/vendor/ckeditor5/49.1.0/ckeditor5.css
COPY --from=ckeditor /assets/LICENSE.md /app/static/vendor/ckeditor5/49.1.0/LICENSE.md
COPY --from=ckeditor /assets/static/ /app/static/
COPY --from=ckeditor /assets/alpine-csp.min.js /app/static/vendor/alpine/3.17.5/cdn.min.js
COPY --from=ckeditor /assets/logo.png /app/branding/logo.png
COPY --from=ckeditor /assets/favicon.png /app/branding/favicon.png
COPY --from=ckeditor /assets/asset-metrics.json /app/asset-metrics.json

RUN groupadd --gid 10001 opensigweave \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin opensigweave \
    && mkdir -p /data/signatures /app/.idp /app/backups \
    && chown -R 10001:10001 /app /data \
    && chmod 0700 /app/backups

USER 10001:10001

EXPOSE 8085

# Only initialize a genuinely new database here. Existing schema upgrades must
# pass the managed updater's journal, backup and integrity checks first.
# Keep the default to one process; operators may scale after verifying DB capacity
# and provider configuration. PostgreSQL serializes rotation across workers.
CMD ["sh", "-c", "python scripts/startup_migration.py && alembic upgrade head && exec uvicorn main:app --host 0.0.0.0 --port 8085 --workers \"${UVICORN_WORKERS:-1}\" --ws wsproto --proxy-headers --forwarded-allow-ips \"${TRUSTED_PROXY_CIDRS:-127.0.0.1}\""]
