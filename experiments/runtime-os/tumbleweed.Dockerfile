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

# tumbleweed: native distribution packages; CI resolves exact digest.
FROM registry.opensuse.org/opensuse/tumbleweed:latest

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

# Use the official content endpoint if the mirror redirector is unavailable. \
RUN if ! zypper --non-interactive refresh; then \
        for repo in /etc/zypp/repos.d/*.repo; do \
            [ -f "$repo" ] || continue; \
            sed -i -e 's|http://download.opensuse.org/|https://downloadcontent.opensuse.org/|g' -e 's|https://download.opensuse.org/|https://downloadcontent.opensuse.org/|g' "$repo"; \
        done; \
        zypper --non-interactive refresh; \
    fi \
    && zypper --non-interactive dup --no-recommends \
    && zypper --non-interactive install --no-recommends python315 python3-pip age postgresql17 openssl ca-certificates shadow \
    && zypper clean --all
# Preserve Python 3.15 and PostgreSQL 17 as comparison requirements.
RUN /usr/bin/python3.15 -c 'import sys; assert sys.version_info[:2] == (3,15), sys.version' \
    && /usr/bin/python3.15 -m venv --without-pip /opt/osw-venv
ENV PATH=/opt/osw-venv/bin:/usr/lib/postgresql17/bin:$PATH
COPY requirements.txt ./
RUN /usr/bin/python3 -m pip --python /opt/osw-venv/bin/python install --no-cache-dir -r requirements.txt \
    && /usr/bin/python3 -m pip --python /opt/osw-venv/bin/python check \
    && pip_package="$(rpm -q --qf '%{NAME}' --whatprovides python3-pip)" \
    && test -n "$pip_package" \
    && zypper --non-interactive remove "$pip_package" && zypper clean --all \
    && python -c 'import importlib.util; assert importlib.util.find_spec("pip") is None'
RUN python -c 'import re, subprocess; tools=("psql","pg_dump","pg_restore"); assert all(re.search(r"\b17\.", subprocess.check_output([tool,"--version"],text=True)) for tool in tools), "PostgreSQL 17 client required"'

COPY . .
COPY --from=ckeditor /assets/ckeditor5.js /app/static/vendor/ckeditor5/49.2.1/ckeditor5.js
COPY --from=ckeditor /assets/ckeditor5.css /app/static/vendor/ckeditor5/49.2.1/ckeditor5.css
COPY --from=ckeditor /assets/LICENSE.md /app/static/vendor/ckeditor5/49.2.1/LICENSE.md
COPY --from=ckeditor /assets/static/ /app/static/
COPY --from=ckeditor /assets/alpine-csp.min.js /app/static/vendor/alpine/3.17.5/cdn.min.js
COPY --from=ckeditor /assets/favicon.png /app/branding/favicon.png
COPY --from=ckeditor /assets/asset-metrics.json /app/asset-metrics.json

RUN python experiments/runtime-os/create_runtime_user.py \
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
