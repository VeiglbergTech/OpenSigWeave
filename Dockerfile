# Pin the CKEditor build stage to an exact Node/Alpine version; Dependabot tracks updates.
FROM node:26.15.1-alpine3.24 AS ckeditor

WORKDIR /build
COPY static/js/ckeditor-entry.js ./ckeditor-entry.js
COPY static/js/ ./static/js/
COPY static/css/ ./static/css/
COPY branding/logo.svg ./logo.svg
COPY scripts/build_frontend_assets.cjs ./build_frontend_assets.cjs
RUN npm install --prefix /tmp/ckeditor5 --no-save --no-package-lock \
        ckeditor5@49.3.2 esbuild@0.28.2 @alpinejs/csp@3.17.5 sharp@0.35.6 \
    && node /build/build_frontend_assets.cjs \
    && test -s /assets/ckeditor5.js && test -s /assets/ckeditor5.css

# Verified openSUSE Tumbleweed manifest index: sha256:93a8cf2588d0ce056299f8d3524d6eccccf28eb85bbeb30546916e1f6046020a.
# Platform manifests: linux/amd64 sha256:9cef4b7221f2858a39e1196ed1569870205c29822bd8fc75b7ef41128b399fb4;
# linux/arm64/v8 sha256:13dd40cdab440131e2586deb07ce3e077b2ae2793c6fec38dd72c0bad0f70c51.
# Changes to this index require rebuilding and revalidating BOTH architectures.
FROM registry.opensuse.org/opensuse/tumbleweed@sha256:93a8cf2588d0ce056299f8d3524d6eccccf28eb85bbeb30546916e1f6046020a AS osw-builder

ARG OSW_RELEASE_TAG=""
ARG OSW_RELEASE_SHA=""
ARG OSW_ADAPTER_ACCEPTANCE_BUILD=0
ENV OSW_RELEASE_TAG=${OSW_RELEASE_TAG} \
    OSW_RELEASE_SHA=${OSW_RELEASE_SHA}
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app:/app/src

WORKDIR /app

# Keep the distribution's existing signing keys and repository signature checks.
# On a mirror outage, retry ONLY via the official openSUSE content endpoint.
RUN if ! zypper --non-interactive refresh; then \
        for repository in /etc/zypp/repos.d/*.repo; do \
            [ -f "$repository" ] || continue; \
            sed -i -e 's|http://download.opensuse.org/|https://downloadcontent.opensuse.org/|g' \
                   -e 's|https://download.opensuse.org/|https://downloadcontent.opensuse.org/|g' "$repository"; \
        done; \
        zypper --non-interactive refresh; \
    fi \
    && zypper --non-interactive dup --no-recommends \
    && zypper --non-interactive install --no-recommends \
        python315 python3-pip age postgresql17 openssl ca-certificates \
    && zypper clean --all

# The Python 3.15 environment uses native Tumbleweed libraries. No wheel
# installer or build compiler is required in the final runtime filesystem.
RUN /usr/bin/python3.15 -c 'import sys; assert sys.version_info[:3] >= (3,15,3),sys.version' \
    && /usr/bin/python3.15 -m venv --without-pip /opt/osw-venv
ENV PATH=/opt/osw-venv/bin:/usr/lib/postgresql17/bin:$PATH
COPY deploy/requirements.txt ./
RUN /usr/bin/python3 -m pip --python /opt/osw-venv/bin/python install --no-cache-dir -r requirements.txt \
    && /usr/bin/python3 -m pip --python /opt/osw-venv/bin/python check \
    && package="$(rpm -q --qf '%{NAME}' --whatprovides python3-pip)" \
    && test -n "$package" \
    && zypper --non-interactive remove "$package" \
    && python -c 'import importlib.util; assert importlib.util.find_spec("pip") is None' \
    && python -c 'import subprocess; tools=("psql","pg_dump","pg_restore"); assert all(" 17." in subprocess.check_output([t,"--version"],text=True) for t in tools), "PostgreSQL 17 tools required"' \
    && zypper clean --all

COPY . .
COPY deploy/alembic.ini ./alembic.ini
RUN test -s /app/adapters/mailcow/rspamd/opensigweave.lua \
    && test -s /app/adapters/mailcow/rspamd/opensigweave_runtime.lua \
    && test -x /app/adapters/mailcow/osw-adapter.sh
COPY --from=ckeditor /assets/ckeditor5.js /app/static/vendor/ckeditor5/49.3.2/ckeditor5.js
COPY --from=ckeditor /assets/ckeditor5.css /app/static/vendor/ckeditor5/49.3.2/ckeditor5.css
COPY --from=ckeditor /assets/LICENSE.md /app/static/vendor/ckeditor5/49.3.2/LICENSE.md
COPY --from=ckeditor /assets/static/ /app/static/
COPY --from=ckeditor /assets/alpine-csp.min.js /app/static/vendor/alpine/3.17.5/cdn.min.js
COPY --from=ckeditor /assets/favicon.png /app/branding/favicon.png
COPY --from=ckeditor /assets/asset-metrics.json /app/asset-metrics.json

# Keep the application tree immutable even if a future operator accidentally
# drops the read-only root mount; only explicit data locations are writable.
RUN python scripts/create_runtime_user.py \
    && mkdir -p /data/signatures /app/.idp /app/backups /app/tls \
    && chown -R 0:0 /app /data \
    && chmod -R go-w /app /data \
    && chown -R 10001:10001 /data/signatures /app/.idp /app/backups /app/tls \
    && chmod 0700 /data/signatures /app/.idp /app/backups /app/tls \
    && install -d -o root -g root -m 0755 /usr/local/share/opensigweave \
    && case "$OSW_ADAPTER_ACCEPTANCE_BUILD" in \
         0) python -m core.adapter_build_manifest ;; \
         1) python -m core.adapter_build_manifest --acceptance ;; \
         *) echo "Invalid adapter acceptance build mode" >&2; exit 1 ;; \
       esac

# Preserve authoritative inventory and RPM database for OS/CVE/SBOM coverage.
# Program binaries, metadata and License files are not equivalent: remove
# unused frontends but leave metadata and shared libraries intact.
RUN rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' \
        > /usr/local/share/opensigweave/rpm-packages.tsv \
    && test -s /usr/local/share/opensigweave/rpm-packages.tsv \
    && rm -f /bin/rpm /usr/bin/rpm /bin/rpm2cpio /usr/bin/rpm2cpio /bin/zypper /usr/bin/zypper \
    && rm -rf /usr/lib64/python3.15/ensurepip \
    && test ! -e /usr/bin/zypper \
    && python -c 'import importlib.util; assert importlib.util.find_spec("pip") is None'

# The final stage contains neither package-manager executables nor pip, but
# retains RPM metadata and the shell used by existing OSW diagnostics/CI.
FROM scratch AS osw-runtime
COPY --from=osw-builder / /
ARG OSW_RELEASE_TAG=""
ARG OSW_RELEASE_SHA=""
ENV OSW_RELEASE_TAG=${OSW_RELEASE_TAG} \
    OSW_RELEASE_SHA=${OSW_RELEASE_SHA} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/src \
    PATH=/opt/osw-venv/bin:/usr/lib/postgresql17/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WORKDIR /app
LABEL org.opencontainers.image.base.name="registry.opensuse.org/opensuse/tumbleweed" \
      org.opencontainers.image.base.digest="sha256:93a8cf2588d0ce056299f8d3524d6eccccf28eb85bbeb30546916e1f6046020a"
USER 10001:10001
EXPOSE 8085 8443
# Preserve the existing migration integrity preflight, Alembic order and Uvicorn.
CMD ["python", "scripts/runtime_entrypoint.py"]
