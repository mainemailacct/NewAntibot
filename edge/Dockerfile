# Build from the repository root:  docker build -f edge/Dockerfile -t antibot-edge .
# Stage 1: the JS sensor bundle (sensor/dist). The image build FAILS when the sensor build fails or
# produces no manifest: a production edge must never ship without its sensor (fix 6). Only local runs
# of the bare binary (no AB_SENSOR_DIR bundle) use the degraded M1 fallback.
# Build stages run on the builder's own architecture (--platform=$BUILDPLATFORM), so multi-arch release images avoid QEMU; Go cross-compiles.
FROM --platform=$BUILDPLATFORM node:26-alpine AS sensor
# AB_SENSOR_VARIANTS = polymorphic variants per build (architecture 16.3; default 64). The stage also builds the beacon, the challenge
# script and the PoW worker (WebAssembly compiled from AssemblyScript) and FAILS when any of them is missing from the manifest.
ARG AB_SENSOR_VARIANTS=64
WORKDIR /src
COPY package.json package-lock.json ./
COPY contracts/ts/package.json contracts/ts/package.json
COPY contracts/schemas contracts/schemas
COPY api/package.json api/package.json
COPY dashboard/package.json dashboard/package.json
COPY testing/harness/package.json testing/harness/package.json
COPY sensor ./sensor
RUN set -eux; sed -i '/"prepare"/d' contracts/ts/package.json; npm ci -w sensor --include-workspace-root --ignore-scripts; AB_SENSOR_VARIANTS="$AB_SENSOR_VARIANTS" npm run build -w sensor; test -s sensor/dist/manifest.json; mkdir -p /out/sensor; cp -r sensor/dist/. /out/sensor/;     AB_SENSOR_VARIANTS="$AB_SENSOR_VARIANTS" node -e "const fs=require('fs'),d='/out/sensor/',m=JSON.parse(fs.readFileSync(d+'manifest.json'));const n=Number(process.env.AB_SENSOR_VARIANTS);const need=[m.file,m.beacon&&m.beacon.file,m.challenge&&m.challenge.file,m.challenge&&m.challenge.worker];for(let i=0;i<n;i++){const v=(m.variants||[])[i];if(!v||v.id!==i)process.exit(2);need.push(v.file,'variants/'+i+'.json')}if(!m.buildId||!m.sri||m.schemaVersion!==2||(m.variants||[]).length!==n)process.exit(3);for(const f of need){if(!f||fs.statSync(d+f).size===0)process.exit(4)}"

FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY decision ./decision
COPY internal ./internal
COPY edge ./edge
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/edge ./edge/cmd/edge && mkdir -p /out/models

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/edge /edge
COPY --from=sensor /out/sensor /app/sensor
# AB_MODEL_DIR: mount point of the `models` volume (an empty directory owned by nonroot so a fresh volume is readable).
COPY --from=build --chown=nonroot:nonroot /out/models /app/models
ENV AB_SENSOR_DIR=/app/sensor AB_MODEL_DIR=/app/models
USER nonroot:nonroot
EXPOSE 8443 8088 9100
EXPOSE 3478/udp
# Distroless has no shell/curl: "edge -healthcheck" GETs /healthz on AB_EDGE_HTTP_ADDR.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD ["/edge", "-healthcheck"]
ENTRYPOINT ["/edge"]
# TCP SYN fingerprinting (AB_TCP_FP_ENABLED=1) needs AF_PACKET capture. Run with
#   docker run --cap-add=NET_RAW --network host ...   (or the compose equivalent)
# and, if the non-root user lacks the capability, build a variant FROM an image with
# libcap2-bin and setcap cap_net_raw+ep on /edge (setcap is not available in distroless).
