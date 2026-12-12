.PHONY: build run docker-up cross clean fmt vet lint test check

BINARY := aegis-7
PREFERRED_BINARY := aegis
VERSION := 1.2.0

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BINARY) .
	cp $(BINARY) $(PREFERRED_BINARY)

run: build
	./$(PREFERRED_BINARY) -addr 127.0.0.1:8787

fmt:
	gofmt -w .

vet:
	go vet ./...

lint:
	golangci-lint run

test:
	go test ./... -race

check: fmt vet lint test

docker-up:
	docker compose up --build -d

cross:
	mkdir -p dist
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$(BINARY)-linux-amd64 .
	cp dist/$(BINARY)-linux-amd64 dist/$(PREFERRED_BINARY)-linux-amd64
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$(BINARY)-linux-arm64 .
	cp dist/$(BINARY)-linux-arm64 dist/$(PREFERRED_BINARY)-linux-arm64
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$(BINARY)-windows-amd64.exe .
	cp dist/$(BINARY)-windows-amd64.exe dist/$(PREFERRED_BINARY)-windows-amd64.exe
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$(BINARY)-darwin-arm64 .
	cp dist/$(BINARY)-darwin-arm64 dist/$(PREFERRED_BINARY)-darwin-arm64

clean:
	rm -f $(BINARY) $(BINARY).exe $(PREFERRED_BINARY) $(PREFERRED_BINARY).exe
	rm -rf dist
