# Suar container image: SvelteKit static frontend + Go backend in a
# minimal, non-root runtime. Builds with Podman or Docker; no host toolchain
# (Go, Node.js) is required.

ARG NODE_IMAGE=docker.io/library/node:24-alpine
ARG GO_IMAGE=docker.io/library/golang:1.27-alpine
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

# --- Frontend build ---------------------------------------------------------
FROM ${NODE_IMAGE} AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- Backend build ----------------------------------------------------------
FROM ${GO_IMAGE} AS api
WORKDIR /src/backend
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
COPY VERSION /src/VERSION
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN VERSION="$(cat /src/VERSION)" && \
    CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w \
        -X suar/internal/version.Version=${VERSION} \
        -X suar/internal/version.Commit=${COMMIT} \
        -X suar/internal/version.BuildDate=${BUILD_DATE}" \
      -o /out/suar ./cmd/suar && \
    mkdir -p /out/data

# --- Runtime ----------------------------------------------------------------
FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="Suar" \
      org.opencontainers.image.description="Agentless remote server operations platform"
COPY --from=api /out/suar /usr/local/bin/suar
COPY --from=web /src/frontend/build /app/web
COPY --from=api --chown=65532:65532 /out/data /data

ENV SUAR_ENV=production \
    SUAR_HTTP_ADDR=:8080 \
    SUAR_DATABASE_PATH=/data/suar.db \
    SUAR_WEB_DIR=/app/web

USER 65532:65532
VOLUME ["/data"]
EXPOSE 8080
# Honoured by Docker and by Podman when building with --format docker;
# compose.yaml declares the same check for both runtimes.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/suar", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/suar"]
CMD ["serve"]
