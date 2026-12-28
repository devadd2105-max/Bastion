.PHONY: all check build bpf test test-root e2e demo fuzz bench clean vet

GO ?= go
JOBS ?= 2
export GOFLAGS = -p=$(JOBS)
PKGS = ./cmd/... ./internal/...
BPF_INCLUDE ?= /usr/include/$(shell uname -m)-linux-gnu

all: build

# Everything, from a clean build. USE_VM=1 runs the kernel tests in QEMU.
check:
	./scripts/test-all.sh

build: bpf
	$(GO) build -o build/bastion ./cmd/bastion

bpf: build/xdp_filter.o

build/xdp_filter.o: bpf/xdp_filter.c
	@mkdir -p build
	clang -O2 -g -Wall -Werror -target bpf -I$(BPF_INCLUDE) -c $< -o $@

vet:
	$(GO) vet $(PKGS)

# No root needed. The XDP tests skip themselves.
test: build vet
	$(GO) test -count=1 $(PKGS)

# Loads the XDP program into the kernel; touches no interface.
test-root: bpf
	BASTION_REQUIRE_BPF=1 $(GO) test -count=1 -v ./internal/xdp/

# Live traffic between two private network namespaces. Root.
e2e: build
	python3 -B tests/e2e.py

demo: build
	./scripts/demo.sh

fuzz:
	./scripts/fuzz.sh

bench: build
	./build/bastion bench
	$(GO) test -run XXX -bench . -benchmem ./internal/reassembly/ ./internal/httpparse/ ./internal/fingerprint/

clean:
	rm -rf build samples/*.pcap
