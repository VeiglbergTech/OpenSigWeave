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

# ubuntu-preflight: native distribution packages; CI resolves exact digest.
FROM ubuntu:26.10 AS pgdg-key
RUN apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update \
    && apt-get install -y --no-install-recommends curl ca-certificates gpg \
    && curl --fail --silent --show-error --location https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /tmp/pgdg.asc \
    && test "$(gpg --batch --show-keys --with-colons /tmp/pgdg.asc | awk -F: '$1=="fpr"{print $10; exit}')" = B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8
FROM ubuntu:26.10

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

# Ubuntu 26.10 native repositories do not contain PostgreSQL 17.
# Trust the official PostgreSQL project key only for its scoped repository.
RUN apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3.15 python3.15-venv age openssl ca-certificates
# Pebble is an unused supervisor included in the Canonical base image.
# OSW starts directly through its own Python entrypoint.
RUN if dpkg-query -S /usr/bin/pebble >/dev/null 2>&1; then \
        owner="$(dpkg-query -S /usr/bin/pebble | cut -d: -f1)"; \
        test "$owner" = pebble && DEBIAN_FRONTEND=noninteractive apt-get purge -y pebble || exit 1; \
    else \
        rm -f /usr/bin/pebble; \
    fi \
    && test ! -e /usr/bin/pebble
COPY --from=pgdg-key /tmp/pgdg.asc /usr/share/keyrings/pgdg.asc
RUN printf '%s\n' 'deb [signed-by=/usr/share/keyrings/pgdg.asc] https://apt.postgresql.org/pub/repos/apt stonking-pgdg main' > /etc/apt/sources.list.d/osw-pgdg.list \
    && printf '%s\n' 'Package: *' 'Pin: origin apt.postgresql.org' 'Pin-Priority: -1' '' 'Package: postgresql-client-17 postgresql-client-common libpq5' 'Pin: origin apt.postgresql.org' 'Pin-Priority: 500' > /etc/apt/preferences.d/osw-pgdg \
    && apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-client-17 \
    && apt-cache policy postgresql-client-17 libpq5 \
    && dpkg-query -W -f='${Version}\n' postgresql-client-17 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' postgresql-client-17)" ge 17.12 \
    && rm -rf /var/lib/apt/lists/*
# Preserve Python 3.15 and PostgreSQL 17 as comparison requirements.
RUN /usr/bin/python3.15 -c 'import sys; assert sys.version_info[:2] == (3,15), sys.version' \
    && /usr/bin/python3.15 -m venv /opt/osw-venv
ENV PATH=/opt/osw-venv/bin:/usr/lib/postgresql/17/bin:$PATH
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --upgrade pip==26.3 \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip check \
    && python -m pip uninstall -y pip \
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
