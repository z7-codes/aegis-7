FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY static ./static
COPY brand.json ./
COPY programs ./programs
RUN CGO_ENABLED=0 go build -trimpath -o /aegis-7 .

FROM alpine:3.21
RUN apk add --no-cache dnsmasq ca-certificates
COPY --from=build /aegis-7 /usr/local/bin/aegis-7
WORKDIR /data
EXPOSE 8083/tcp 5353/udp
ENTRYPOINT ["/usr/local/bin/aegis-7", "collab"]
CMD ["--out", "/data", "--listen", "0.0.0.0:8083", "--dns-listen", "0.0.0.0:5353", "--dns-mode", "dnsmasq", "--dns-answer", "127.0.0.1"]
