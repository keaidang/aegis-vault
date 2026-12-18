FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" ./web/static/wasm_exec.js && \
    GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w' -o ./web/static/aegis_pq.wasm ./cmd/aegis-wasm && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/aegis-vault ./cmd/aegis-vault

FROM alpine:3.21
RUN apk add --no-cache ca-certificates coreutils
WORKDIR /app
COPY --from=builder /out/aegis-vault /app/aegis-vault
ENV BIND_ADDR=0.0.0.0
ENV PORT=46746
ENV AEGIS_DATA_DIR=/app/data
ENV AUDIT_LOG_DIR=/app/data
EXPOSE 46746
ENTRYPOINT ["/app/aegis-vault"]
