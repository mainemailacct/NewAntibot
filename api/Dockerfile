# syntax=docker/dockerfile:1
# Build from the repo root:  docker build -f api/Dockerfile -t antibot-api .
# One image, two commands:   `server` (default, REST API)  |  `ingest` (decision-event worker, T-011).

# ---- build ----
# The build stage only produces JavaScript, so it runs on the builder architecture (no QEMU for multi-arch images).
# The deps stage stays on the target platform: @node-rs/argon2 ships a native binary.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY contracts/ts/package.json contracts/ts/
COPY api/package.json api/
COPY dashboard/package.json dashboard/
COPY sensor/package.json sensor/
COPY testing/harness/package.json testing/harness/
RUN sed -i "/\"prepare\"/d" contracts/ts/package.json && npm ci --ignore-scripts --workspace @antibot/api --workspace @antibot/contracts --include-workspace-root
COPY tsconfig.base.json ./
COPY contracts/ contracts/
COPY api/ api/
RUN npm run build -w @antibot/contracts && npm run build -w @antibot/api && npm run build:cli -w @antibot/api

# ---- runtime deps (production only) ----
FROM node:22-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
COPY contracts/ts/package.json contracts/ts/
COPY api/package.json api/
COPY dashboard/package.json dashboard/
COPY sensor/package.json sensor/
COPY testing/harness/package.json testing/harness/
# the contracts `prepare` script needs dev tooling; the built dist is copied from the build stage instead
RUN sed -i '/"prepare"/d' contracts/ts/package.json \
 && npm ci --omit=dev --ignore-scripts --workspace @antibot/api --workspace @antibot/contracts --include-workspace-root=false \
 && npm cache clean --force

# ---- runtime ----
FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
# workspace-local deps (npm nests version-conflicting packages, e.g. the OpenTelemetry 0.57 SDK, under api/node_modules)
COPY --from=deps /app/api/node_modules ./api/node_modules
COPY --from=deps /app/package.json ./package.json
COPY --from=build /app/contracts/ts/package.json ./contracts/ts/package.json
COPY --from=build /app/contracts/ts/dist ./contracts/ts/dist
COPY --from=build /app/contracts/openapi.yaml ./contracts/openapi.yaml
COPY --from=build /app/contracts/signal-catalog.json ./contracts/signal-catalog.json
COPY --from=build /app/api/package.json ./api/package.json
COPY --from=build /app/api/dist ./api/dist
# compiled CLI scripts (seed, seed-events, resync): `docker compose exec api docker-entrypoint.sh seed`
COPY --from=build /app/api/dist-cli ./api/dist-cli
COPY --from=build /app/api/drizzle ./api/drizzle
COPY --from=build /app/api/data ./api/data
COPY api/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh \
 && mkdir -p /data && chown -R node:node /data /app
USER node
ENV AB_DATA_DIR=/data AB_API_PORT=4000 AB_OPENAPI_PATH=/app/contracts/openapi.yaml AB_SIGNAL_CATALOG_PATH=/app/contracts/signal-catalog.json
WORKDIR /app/api
EXPOSE 4000
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["server"]
