FROM golang:1.27-alpine AS build
ARG VERSION=1.1.0
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY static ./static
COPY brand.json tools.json ./
COPY programs ./programs
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /aegis-7 .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates bash \
    && adduser -D -h /home/aegis aegis
COPY --from=build /aegis-7 /usr/local/bin/aegis-7
RUN ln -s /usr/local/bin/aegis-7 /usr/local/bin/aegis
RUN mkdir -p /data && chown -R aegis:aegis /data
USER aegis
WORKDIR /home/aegis
EXPOSE 8787
VOLUME ["/data"]
CMD ["aegis", "-addr", ":8787", "-data", "/data/state.json"]
