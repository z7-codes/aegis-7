.PHONY: build run docker-up cross clean fmt vet lint test check

BINARY := aegis-7
VERSION := 1.2.0

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BINARY) .

run: build
	./$(BINARY) -addr 127.0.0.1:8787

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
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$(BINARY)-linux-arm64 .
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$(BINARY)-windows-amd64.exe .
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$(BINARY)-darwin-arm64 .

clean:
	rm -f $(BINARY) $(BINARY).exe
	rm -rf dist
