FROM golang:1.22-alpine AS builder

WORKDIR /src

RUN apk add --no-cache ca-certificates git && go install mvdan.cc/garble@v0.12.1

COPY go.mod go.sum ./
COPY private-math ./private-math
COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=5.2.0

RUN CGO_ENABLED=0 GOOS=linux garble -literals -tiny build \
        -trimpath \
        -ldflags="-s -w -X main.version=${VERSION}" \
        -o /out/flowsentry ./cmd/flowsentry

FROM scratch

# Корневые сертификаты нужны для исходящих http-запросов (webhook-экспортер)
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# шаблон конфигурации 
# монтируется/переопределяется при запуске
COPY config.yaml /etc/flowsentry/config.yaml
COPY --from=builder /out/flowsentry /flowsentry

USER 65532:65532

ENTRYPOINT ["/flowsentry"]
