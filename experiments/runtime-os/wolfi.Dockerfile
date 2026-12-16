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

# Wolfi rolling glibc runtime; resolved digest recorded before build.
FROM cgr.dev/chainguard/wolfi-base:latest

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

# Wolfi package availability is part of the compatibility experiment.
RUN apk upgrade --no-cache \
    && apk add --no-cache python-3.15 py3.15-pip age openssl shadow ca-certificates \
    && (apk add --no-cache 'postgresql-17-client>=17.11-r0' 'postgresql-17-client-base>=17.11-r0' \
        || { \
            echo 'Default repository has no usable patched PostgreSQL 17 client; checking official public Wolfi repository with existing trusted keys'; \
            apk add --no-cache --repository https://packages.wolfi.dev/os \
                'postgresql-17-client>=17.11-r0' 'postgresql-17-client-base>=17.11-r0' \
            || { echo 'BLOCKED: patched PostgreSQL 17 client unavailable from trusted Wolfi repositories'; exit 1; }; \
        }) \
    && apk info -v postgresql-17-client postgresql-17-client-base \
    && pg_dump --version && pg_restore --version \
    && python3.15 -m venv --without-pip /opt/osw-venv
ENV PATH=/opt/osw-venv/bin:$PATH

COPY requirements.txt ./
# Upgrade the build-time package installer; it bundles third-party libraries.
# After installing all pinned dependencies, remove pip from the production
# filesystem. OpenSigWeave does not need a package installer at runtime.
RUN python -c 'import sys; assert sys.version_info[:2] == (3, 15), sys.version' \
    && /usr/bin/python3.15 -m pip --python /opt/osw-venv/bin/python install --no-cache-dir -r requirements.txt \
    && /usr/bin/python3.15 -m pip --python /opt/osw-venv/bin/python check \
    && apk del py3.15-pip \
    && python -c 'import importlib.util; assert importlib.util.find_spec("pip") is None'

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
    && chown -R 0:0 /app /data \
    && chmod -R go-w /app /data \
    && chown -R 10001:10001 /data/signatures /app/.idp /app/backups /app/tls \
    && chmod 0700 /data/signatures /app/.idp /app/backups /app/tls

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
CMD ["python", "experiments/runtime-os/entrypoint.py"]
