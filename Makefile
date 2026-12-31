.PHONY: build test bench demo cross-build clean

BINARY := mcpvfs

build:
	CGO_ENABLED=0 go build -o $(BINARY) ./cmd/mcpvfs

test:
	go vet ./...
	go test -v -race -count=1 ./...

# Same-machine baseline only; not a CI gate (CI machine noise).
bench:
	go test ./internal/guard/ ./internal/vfs/ ./internal/script/ -run '^$$' -bench . -benchmem

demo: build
	./$(BINARY) mount --policy prompt-destructive --audit-log /tmp/mcpvfs-audit.jsonl \
		stdio:// /tmp/mcp-demo -- python3 testdata/mock_mcp.py

cross-build:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o dist/$(BINARY)-darwin-arm64 ./cmd/mcpvfs
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -o dist/$(BINARY)-darwin-amd64 ./cmd/mcpvfs
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -o dist/$(BINARY)-linux-amd64  ./cmd/mcpvfs
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -o dist/$(BINARY)-linux-arm64  ./cmd/mcpvfs

clean:
	rm -rf $(BINARY) dist
