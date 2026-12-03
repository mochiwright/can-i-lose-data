E2E_CLUSTER    ?= can-i-lose-data-e2e
E2E_KUBECONFIG := $(CURDIR)/.e2e/kubeconfig
VERSION        ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test race cover fuzz lint mutation corpus e2e e2e-up e2e-down demo release-check clean

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/can-i-lose-data ./cmd/can-i-lose-data

test:
	go test ./...

race:
	go test -race -count=1 ./...

# Fails unless every statement in the project is covered by a test.
cover:
	go test -count=1 -coverpkg=./... -coverprofile=coverage.out ./...
	@go tool cover -func=coverage.out | tail -1
	@go tool cover -func=coverage.out | tail -1 | grep -q '100.0%' || (echo "coverage is below 100%"; exit 1)

fuzz:
	go test ./internal/inventory -run '^$$' -fuzz FuzzAddManifests -fuzztime 60s
	go test ./internal/analyze -run '^$$' -fuzz FuzzRun -fuzztime 60s -fuzzminimizetime 1x

lint:
	golangci-lint run

# Plants realistic bugs in a copy of the code and checks the tests catch them.
mutation:
	python3 hack/mutants.py

# Compares the RBAC evaluator with other tools' test data (see test/corpus).
corpus:
	CORPUS_DIR=$(CORPUS_DIR) go test -tags corpus -count=1 -v ./test/corpus

# e2e uses a throwaway kind cluster with its own kubeconfig file, so it never
# reads or changes ~/.kube/config.
e2e: e2e-up
	KUBECONFIG=$(E2E_KUBECONFIG) go test -tags e2e -count=1 -v ./test/e2e; \
	status=$$?; $(MAKE) e2e-down; exit $$status

e2e-up:
	@mkdir -p .e2e
	kind create cluster --name $(E2E_CLUSTER) --kubeconfig $(E2E_KUBECONFIG) --wait 120s

e2e-down:
	kind delete cluster --name $(E2E_CLUSTER) --kubeconfig $(E2E_KUBECONFIG)

# Re-records docs/demo.gif (needs vhs).
demo: build
	vhs docs/demo.tape

# Builds every release artifact locally without publishing (needs goreleaser).
release-check:
	goreleaser check
	goreleaser release --snapshot --clean --skip=docker

clean:
	rm -rf bin .e2e dist
