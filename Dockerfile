# syntax=docker/dockerfile:1

# Build the UI once on the runner, even for a multi-platform image.
FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Test natively and cross-compile the pure-Go binary for each target.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS go-builder
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist
RUN --mount=type=cache,target=/root/.cache/go-build go test -mod=readonly ./...
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -trimpath \
    -ldflags="-s -w" -o /out/nginx-pulse ./cmd/nginx-pulse

# Only the binary and runtime dependencies ship in the image.
FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=go-builder /out/nginx-pulse /app/nginx-pulse
ENV TZ=Asia/Shanghai
ENV DATA_DIR=/app/data
ENV NGINX_DIR=/app/data/nginx
ENV GOMEMLIMIT=80MiB
ENV GOGC=75
EXPOSE 8090
ENTRYPOINT ["/app/nginx-pulse"]
