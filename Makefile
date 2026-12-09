# Tool versions are pinned; bump them deliberately.
STATICCHECK = honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK = golang.org/x/vuln/cmd/govulncheck@v1.10.0
GOSEC       = github.com/securego/gosec/v2/cmd/gosec@v2.30.0

.PHONY: build test e2e lint fmt web-deps linux-smoke demo

build:
	cd web && npm run build
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/steelpass ./cmd/steelpass

web-deps:
	cd web && npm ci --ignore-scripts && npx playwright install chromium

test:
	go test ./...
	cd web && npm run typecheck && npm test

e2e:
	cd web && npm run build && npm run e2e && npx playwright test

# Local demo with your own passkeys: you are an Owner and a Member (see README, Development).
demo:
	web/scripts/demo.sh

# Linux smoke test in a throwaway Lima VM (deploy/smoke/README.md). Never on a real server.
linux-smoke:
	deploy/smoke/run.sh

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go run $(STATICCHECK) ./...
	go run $(GOSEC) -quiet ./...
	go run $(GOVULNCHECK) ./...
	cd web && npm audit --omit=dev

fmt:
	gofmt -w cmd internal
