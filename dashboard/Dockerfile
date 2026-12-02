ARG KORDEX_NODE_BASE=docker.io/library/node:22.23.5-alpine3.24@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
ARG KORDEX_NODE_RUNTIME_BASE=docker.io/library/node:22.23.5-alpine3.24@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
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
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
# npm and Corepack are build tools and are not needed by the runtime server.
# Removing them avoids carrying their vulnerable package trees into production.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
COPY --from=runtime-apk-packages /tmp/runtime-apk-packages/*.apk /tmp/runtime-apk-packages/
RUN apk add --no-network --no-cache --upgrade /tmp/runtime-apk-packages/*.apk \
    && for package in busybox-1.37.0-r32 busybox-binsh-1.37.0-r32 ssl_client-1.37.0-r32 libcrypto3-3.5.10-r0 libssl3-3.5.10-r0; do \
      apk list -I | grep -Fq "${package} "; \
    done \
    && test -s /etc/ssl/cert.pem \
    && rm -rf /tmp/runtime-apk-packages
COPY --from=build --chown=65532:65532 /app/public ./public
COPY --from=build --chown=65532:65532 /app/.next/standalone ./
COPY --from=build --chown=65532:65532 /app/.next/static ./.next/static
EXPOSE 3000
USER 65532:65532
CMD ["server.js"]
