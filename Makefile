.PHONY: run build test fmt vet lint vuln proto clean

BINARY := bin/aether

run:
	go run ./cmd/aether

build:
	go build -o $(BINARY) ./cmd/aether

test:
	go test -v ./...

fmt:
	gofmt -w .

vet:
	go vet ./...

lint:
	golangci-lint run ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

proto:
	buf generate

clean:
	rm -rf bin/ *.db *.db-shm *.db-wal
