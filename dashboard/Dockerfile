ARG KORDEX_NODE_BASE=docker.io/library/node:22.23.5-alpine3.25@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694
ARG KORDEX_NODE_RUNTIME_BASE=docker.io/library/node:22.23.5-alpine3.25@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694
FROM ${KORDEX_NODE_BASE} AS deps
WORKDIR /app
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
FROM ${KORDEX_NODE_BASE} AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY dashboard/ ./
RUN npm run build
FROM ${KORDEX_NODE_RUNTIME_BASE} AS runtime-apk-packages
WORKDIR /tmp/runtime-apk-packages
COPY dashboard/runtime-apk-packages.lock.json ./
COPY dashboard/scripts/fetch-runtime-apk-packages.mjs ./
RUN node ./fetch-runtime-apk-packages.mjs
FROM ${KORDEX_NODE_RUNTIME_BASE} AS runtime
ARG KORDEX_SOURCE_REVISION=unknown
ARG KORDEX_SOURCE_URL=https://github.com/kevin-phan-25/kordex
ARG KORDEX_BUILD_TIME=unknown
LABEL org.opencontainers.image.title="kordex-dashboard" \
      org.opencontainers.image.source="${KORDEX_SOURCE_URL}" \
      org.opencontainers.image.revision="${KORDEX_SOURCE_REVISION}" \
      org.opencontainers.image.created="${KORDEX_BUILD_TIME}"
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0 KORDEX_BUILD_REVISION="${KORDEX_SOURCE_REVISION}"
# npm and Corepack are build tools and are not needed by the runtime server.
# Removing them avoids carrying their vulnerable package trees into production.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
COPY --from=runtime-apk-packages /tmp/runtime-apk-packages/*.apk /tmp/runtime-apk-packages/
COPY --from=runtime-apk-packages /tmp/runtime-apk-packages/installed-package-lock.tsv /tmp/runtime-apk-packages/
RUN apk add --no-network --no-cache --upgrade /tmp/runtime-apk-packages/*.apk \
    && while read -r name version; do \
      test "$(apk list --installed "${name}" | cut -d' ' -f1)" = "${name}-${version}"; \
    done < /tmp/runtime-apk-packages/installed-package-lock.tsv \
    && test -s /etc/ssl/cert.pem \
    && rm -rf /tmp/runtime-apk-packages
COPY --from=build --chown=65532:65532 /app/public ./public
COPY --from=build --chown=65532:65532 /app/.next/standalone ./
COPY --from=build --chown=65532:65532 /app/.next/static ./.next/static
EXPOSE 3000
USER 65532:65532
CMD ["server.js"]
