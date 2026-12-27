# Stage 1: Build Vue 3 frontend
FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: Build static pure-Go binary with embedded frontend
FROM golang:1.23-alpine AS go-builder
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist
RUN go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/nginx-pulse ./cmd/nginx-pulse

# Stage 3: Minimal runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=go-builder /out/nginx-pulse /app/nginx-pulse
ENV TZ=Asia/Shanghai
ENV GOMEMLIMIT=80MiB
ENV GOGC=75
EXPOSE 8090
ENTRYPOINT ["/app/nginx-pulse"]
