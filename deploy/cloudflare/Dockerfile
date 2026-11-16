FROM docker.io/library/golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
COPY deploy/cloudflare/receiverproxy ./deploy/cloudflare/receiverproxy
RUN CGO_ENABLED=0 go build -trimpath -o /out/antispy ./cmd/antispy && \
    CGO_ENABLED=0 go build -trimpath -o /out/mockllm ./cmd/mockllm && \
    CGO_ENABLED=0 go build -trimpath -o /out/receiverproxy ./deploy/cloudflare/receiverproxy

FROM docker.io/library/debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates poppler-utils && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /out/ /app/
COPY scripts/showcase.config.json /app/showcase.json
COPY deploy/cloudflare/start.sh /app/start.sh
USER 65532:65532
EXPOSE 8080 9003 10000
ENTRYPOINT ["/bin/bash", "/app/start.sh"]
