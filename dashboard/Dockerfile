# syntax=docker/dockerfile:1
# Build context: repository root (npm workspaces).
#   docker build -f dashboard/Dockerfile -t antibot-dashboard .   (set AB_API_URL at run time; default http://api:4000)
# deps and build run on the builder architecture (no QEMU for multi-arch images); the dashboard has no native runtime dependency
# (no next/image, so sharp is never loaded).
FROM --platform=$BUILDPLATFORM node:22-alpine AS deps
WORKDIR /repo
COPY package.json package-lock.json ./
COPY dashboard/package.json dashboard/package.json
COPY contracts/ts/package.json contracts/ts/package.json
COPY api/package.json api/package.json
COPY testing/harness/package.json testing/harness/package.json
COPY sensor/package.json sensor/package.json
RUN npm ci --workspace dashboard --include-workspace-root=false --ignore-scripts

FROM --platform=$BUILDPLATFORM node:22-alpine AS build
WORKDIR /repo
# AB_API_URL is NOT needed at build time: /api/* is proxied by a Route Handler that reads it per request.
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /repo/node_modules ./node_modules
COPY --from=deps /repo/dashboard/node_modules ./dashboard/node_modules
COPY package.json package-lock.json ./
COPY dashboard ./dashboard
COPY contracts/openapi.yaml ./contracts/openapi.yaml
WORKDIR /repo/dashboard
RUN npx next build

FROM node:22-alpine AS run
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
ENV AB_API_URL=http://api:4000
WORKDIR /app
RUN addgroup -S app && adduser -S app -G app
COPY --from=build --chown=app:app /repo/dashboard/.next/standalone ./
COPY --from=build --chown=app:app /repo/dashboard/.next/static ./dashboard/.next/static
COPY --from=build --chown=app:app /repo/dashboard/public ./dashboard/public
USER app
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:3000/login >/dev/null || exit 1
CMD ["node", "dashboard/server.js"]
