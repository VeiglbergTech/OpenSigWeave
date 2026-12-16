# Pin the CKEditor build stage to an exact Node/Alpine version; Dependabot tracks updates.
FROM node:26.15.0-alpine3.24 AS ckeditor

WORKDIR /build
COPY static/js/ckeditor-entry.js ./ckeditor-entry.js
COPY static/js/ ./static/js/
COPY static/css/ ./static/css/
COPY branding/logo.svg ./logo.svg
COPY scripts/build_frontend_assets.cjs ./build_frontend_assets.cjs
RUN npm install --prefix /tmp/ckeditor5 --no-save --no-package-lock \
        ckeditor5@49.2.1 esbuild@0.28.2 @alpinejs/csp@3.17.5 sharp@0.35.6 \
    && node /build/build_frontend_assets.cjs \
    && test -s /assets/ckeditor5.js && test -s /assets/ckeditor5.css

# Python 3.15.2 (2026-10-25 security release), Debian 13 / Trixie; multi-platform index digest.
FROM python:3.15.2-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

ARG OSW_RELEASE_TAG=""
ARG OSW_RELEASE_SHA=""
# Legacy beta-only build option; regular beta builds are eligible by default.
# Deliberately not an ENV variable.
ARG OSW_ADAPTER_ACCEPTANCE_BUILD=0
ENV OSW_RELEASE_TAG=${OSW_RELEASE_TAG} \
    OSW_RELEASE_SHA=${OSW_RELEASE_SHA}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app:/app/src

WORKDIR /app

# Apply security updates available for the pinned Debian base image.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends age postgresql-client openssl \
    && rm -rf /var/lib/apt/lists/*

# Install the Debian fixes for CVE-2026-91094 and CVE-2026-119586 while
# Trixie lacks them. The signed snapshot is used only to download these two
# packages. APT resolves their dependencies against Trixie without removals.
RUN set -eu; \
    updates_dir=$(mktemp -d); \
    chmod 0755 "$updates_dir"; \
    install -d "$updates_dir/lists"; \
    install -d -o _apt "$updates_dir/packages"; \
    printf '%s\n' 'deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian/20261216T000000Z/ sid main' > "$updates_dir/sid.list"; \
    snapshot_apt() { apt-get -o Dir::Etc::sourcelist="$updates_dir/sid.list" -o Dir::Etc::sourceparts=- -o Dir::State::lists="$updates_dir/lists" "$@"; }; \
    snapshot_apt update; \
    (cd "$updates_dir/packages" && snapshot_apt download dpkg=1.23.12 libsqlite3-0=3.55.0-1); \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove --no-install-recommends "$updates_dir"/packages/*.deb; \
    test "$(dpkg-query -W -f='${Version}' dpkg)" = '1.23.12'; \
    python -c 'import sqlite3; assert sqlite3.sqlite_version_info == (3, 55, 0), sqlite3.sqlite_version'; \
    rm -rf "$updates_dir" /var/lib/apt/lists/*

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
COPY --from=ckeditor /assets/ckeditor5.js /app/static/vendor/ckeditor5/49.2.1/ckeditor5.js
COPY --from=ckeditor /assets/ckeditor5.css /app/static/vendor/ckeditor5/49.2.1/ckeditor5.css
COPY --from=ckeditor /assets/LICENSE.md /app/static/vendor/ckeditor5/49.2.1/LICENSE.md
COPY --from=ckeditor /assets/static/ /app/static/
COPY --from=ckeditor /assets/alpine-csp.min.js /app/static/vendor/alpine/3.17.5/cdn.min.js
COPY --from=ckeditor /assets/favicon.png /app/branding/favicon.png
COPY --from=ckeditor /assets/asset-metrics.json /app/asset-metrics.json

RUN groupadd --gid 10001 opensigweave \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin opensigweave \
    && mkdir -p /data/signatures /app/.idp /app/backups /app/tls \
    && chown -R 10001:10001 /app /data \
    && chmod 0700 /app/backups /app/tls

# Freeze the adapter inventory outside the application user's writable tree.
# Unversioned/dev and alpha builds do not acquire a release manifest.
RUN install -d -o root -g root -m 0755 /usr/local/share/opensigweave \
    && case "$OSW_ADAPTER_ACCEPTANCE_BUILD" in \
         0) python -m core.adapter_build_manifest ;; \
         1) python -m core.adapter_build_manifest --acceptance ;; \
         *) echo "Invalid adapter acceptance build mode" >&2; exit 1 ;; \
       esac

USER 10001:10001

EXPOSE 8085 8443

# Only initialize a genuinely new database here. Existing schema upgrades must
# pass the managed updater's journal, backup and integrity checks first.
# Keep the default to one process; operators may scale after verifying DB capacity
# and provider configuration. PostgreSQL serializes rotation across workers.
CMD ["sh", "-c", "python scripts/startup_migration.py && alembic upgrade head && exec python scripts/web_runtime.py"]
