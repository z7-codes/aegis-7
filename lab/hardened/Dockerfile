FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
COPY seeds.json ./
COPY static ./static
RUN CGO_ENABLED=0 go build -o /out/hardened .

FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates
COPY --from=build /out/hardened /hardened
EXPOSE 8080
ENTRYPOINT ["/hardened"]
