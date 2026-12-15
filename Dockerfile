# QuickRelay relay + web console. TLS is terminated at the edge, so the
# container only listens on plain HTTP/WS.
FROM golang:1.22.10-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/quickrelay-server ./cmd/server

FROM alpine:3.20
RUN addgroup -S quickrelay \
    && adduser -S -G quickrelay quickrelay \
    && mkdir -p /data \
    && chown quickrelay:quickrelay /data
COPY --from=build /out/quickrelay-server /usr/local/bin/quickrelay-server
USER quickrelay
ENV QUICKRELAY_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/quickrelay-server"]
