.PHONY: run build test fmt vet clean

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

clean:
	rm -rf bin/ *.db *.db-shm *.db-wal
