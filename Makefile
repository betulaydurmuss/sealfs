BIN     := bin/sealfs
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint demo serve docker clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/sealfs

test:
	go test -race ./...

lint:
	golangci-lint run ./...

demo: build
	rm -f testdata/journal.jsonl && $(BIN) demo -journal testdata/journal.jsonl -baseline testdata/baseline.json -tamper testdata/journal-tampered.jsonl

serve: build
	$(BIN) serve -demo

docker:
	docker build --build-arg VERSION=$(VERSION) -t sealfs:$(VERSION) .

clean:
	rm -rf bin dist
