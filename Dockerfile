# Stage 1: Build React + Vite + Tailwind Dashboard
FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: Build static Go binary with embedded UI & pure-Go SQLite (no CGO)
FROM golang:1.23-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/veyl ./cmd/veyl

# Stage 3: Minimal Alpine runtime image (~19MB unpacked, ~8MB compressed)
FROM alpine:3.21
RUN adduser -D -H -u 10001 veyl \
    && mkdir -p /data /etc/ssl/certs \
    && chown -R veyl:veyl /data

COPY --from=go-builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=go-builder /out/veyl /usr/local/bin/veyl

ENV VEYL_PORT=8080 \
    VEYL_DB_PATH=/data/veyl.db

USER veyl
WORKDIR /data
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${VEYL_PORT}/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/veyl"]
