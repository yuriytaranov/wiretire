.PHONY: help build build-linux-arm64 build-linux-amd64 build-linux-deb build-android-bridge build-android-apk build-darwin-arm64 test test-unit check-secrets lab-up lab-m00 lab-m01 lab-m01-perf lab-m03 lab-m04 lab-m05 lab-m05-recheck lab-vps-bench lab-vps512-bench lab-m06 lab-m07 lab-m08 lab-m09-demo lab-m09 lab-m10 verify-m03 lab-clean proto

LIMA_VM ?= wiretire-lab
BIN_DIR ?= bin

help:
	@echo "WireTire targets:"
	@echo "  make test-unit          Run unprivileged Go unit tests with -race"
	@echo "  make build              Build host binaries into ./$(BIN_DIR)"
	@echo "  make build-linux-arm64  Cross-compile Linux arm64 binaries for Lima lab / arm64 VPS"
	@echo "  make build-linux-amd64  Cross-compile Linux amd64 binaries for x86_64 VPS"
	@echo "  make build-darwin-arm64 Cross-compile macOS arm64 binaries"
	@echo "  make check-secrets      Verify no private keys or secret material in repo/reports"
	@echo "  make lab-up             Ensure isolated Lima VM ($(LIMA_VM)) is running"
	@echo "  make lab-m00            Run M00 netns isolation + real AWG TUN verification in Lima"
	@echo "  make lab-m01            Run M01 T01-T03 + benchmark verification in Lima"
	@echo "  make lab-m03            Run M03 identity & CA laboratory checks in Lima"
	@echo "  make lab-m04            Run M04 Raft cluster laboratory checks in Lima"
	@echo "  make lab-m05            Run M05 dataplane & route verification in Lima"
	@echo "  make lab-m05-recheck    Run M05 security & recheck verification in Lima"
	@echo "  make lab-m06            Run M06 monitoring & status verification in Lima"
	@echo "  make lab-m07            Run M07 client core & local SOCKS5 verification in Lima"
	@echo "  make lab-m08            Run M08 multi-profile SOCKS5 verification in Lima"
	@echo "  make lab-m09-demo       Run M09 3-flow demo (daily system + work:1081 + reserve:1082)"
	@echo "  make lab-m09            Run M09 full verification (helper security, T17 anti-leak, T18 crash/rollback)"
	@echo "  make lab-m10            Run M10 verification (T19 recovery, T20 owner/certs, T21 load/diag, pilot rehearsal)"
	@echo "  make lab-vps512-bench   Run whole-machine 1 vCPU / 512 MiB disposable Lima VM benchmark"
	@echo "  make verify-m03         Run local M03 CLI & mTLS verification"
	@echo "  make lab-clean          Clean up all WireTire test netns/processes in Lima"
	@echo "  make proto              Generate Go protobuf/gRPC code for api/v1"

build:
	mkdir -p $(BIN_DIR)
	go build -o $(BIN_DIR)/wiretire-server ./cmd/wiretire-server
	go build -o $(BIN_DIR)/wiretire ./cmd/wiretire
	go build -o $(BIN_DIR)/wiretire-syshelper ./cmd/wiretire-syshelper
	go build -o $(BIN_DIR)/wiretire-lab-tool ./cmd/wiretire-lab-tool

build-linux-arm64:
	mkdir -p $(BIN_DIR)/linux-arm64
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o $(BIN_DIR)/linux-arm64/wiretire-server ./cmd/wiretire-server
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o $(BIN_DIR)/linux-arm64/wiretire ./cmd/wiretire
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o $(BIN_DIR)/linux-arm64/wiretire-syshelper ./cmd/wiretire-syshelper
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o $(BIN_DIR)/linux-arm64/wiretire-lab-tool ./cmd/wiretire-lab-tool

build-linux-amd64:
	mkdir -p $(BIN_DIR)/linux-amd64
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o $(BIN_DIR)/linux-amd64/wiretire-server ./cmd/wiretire-server
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o $(BIN_DIR)/linux-amd64/wiretire ./cmd/wiretire
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o $(BIN_DIR)/linux-amd64/wiretire-syshelper ./cmd/wiretire-syshelper
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o $(BIN_DIR)/linux-amd64/wiretire-lab-tool ./cmd/wiretire-lab-tool

build-linux-deb: build-linux-amd64 build-linux-arm64 lab-up
	chmod +x packaging/linux/build-deb.sh
	limactl shell $(LIMA_VM) -- bash "$(CURDIR)/packaging/linux/build-deb.sh"

build-android-bridge:
	chmod +x packaging/android/build-bridge.sh
	bash packaging/android/build-bridge.sh

build-android-apk: build-android-bridge
	cd android && ./gradlew :app:testDebugUnitTest :app:assembleDebug --no-daemon
	mkdir -p dist/android
	cp android/app/build/outputs/apk/debug/app-debug.apk dist/android/wiretire-android-0.1.0-debug.apk

build-darwin-arm64:
	mkdir -p $(BIN_DIR)/darwin-arm64
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o $(BIN_DIR)/darwin-arm64/wiretire-server ./cmd/wiretire-server
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o $(BIN_DIR)/darwin-arm64/wiretire ./cmd/wiretire
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o $(BIN_DIR)/darwin-arm64/wiretire-syshelper ./cmd/wiretire-syshelper
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o $(BIN_DIR)/darwin-arm64/wiretire-lab-tool ./cmd/wiretire-lab-tool

test-unit:
	go test -race -count=1 ./...

check-secrets:
	@! grep -rnE --exclude-dir=.git --exclude-dir=bin --exclude-dir=dist --exclude-dir=build --exclude-dir=.gradle --exclude-dir=.kotlin --exclude-dir=jniLibs --exclude-dir=.lab-tmp --exclude-dir=.tools-gopath \
		'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|private_key=[0-9a-f]{64}|/Users/[A-Za-z0-9._-]+' . \
		|| (echo "ERROR: possible secret material or personal host path detected!" && exit 1)
	@echo "check-secrets: OK"

lab-up:
	@if ! limactl list -q | grep -qx "$(LIMA_VM)"; then \
		limactl start --name="$(LIMA_VM)" --tty=false --set '.mounts=[{"location":"$(CURDIR)","writable":true}]' test/lab/lima/wiretire-lab.yaml; \
	elif [ "$$(limactl list --format '{{.Name}} {{.Status}}' | awk '$$1=="$(LIMA_VM)"{print $$2}')" != "Running" ]; then \
		limactl start "$(LIMA_VM)"; \
	fi

lab-m00: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m00_verify.sh"

lab-m01: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m01_verify.sh"

lab-m01-perf: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m01_perf_verify.sh"

lab-m03: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m03_lab_verify.sh"

lab-m04: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m04_lab_verify.sh"

lab-m05: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m05_lab_verify.sh"

lab-m05-recheck: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m05_recheck_verify.sh"

lab-vps-bench: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/vps_bench.sh"

lab-vps512-bench: build-linux-arm64
	bash "$(CURDIR)/test/lab/vps512_bench.sh"

lab-m06: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m06_lab_verify.sh"

lab-m07: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m07_lab_verify.sh"

lab-m08: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m08_lab_verify.sh"

lab-m09-demo: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m09_demo.sh"

lab-m09: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m09_verify.sh"

lab-m10: build-linux-arm64 lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/m10_verify.sh"

verify-m03: build
	bash test/m03_cli_verify.sh

lab-clean: lab-up
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/lab.sh" clean

PROTOC_GEN_GO_VERSION := v1.36.12
PROTOC_GEN_GO_GRPC_VERSION := v1.5.1
PROTO_TOOLS_DIR := .tools-gopath

proto: lab-up
	mkdir -p $(PROTO_TOOLS_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOPATH=$(CURDIR)/$(PROTO_TOOLS_DIR) \
		go install google.golang.org/protobuf/cmd/protoc-gen-go@$(PROTOC_GEN_GO_VERSION)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOPATH=$(CURDIR)/$(PROTO_TOOLS_DIR) \
		go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@$(PROTOC_GEN_GO_GRPC_VERSION)
	limactl shell $(LIMA_VM) -- bash -lc 'cd "$(CURDIR)" && PATH="$(CURDIR)/$(PROTO_TOOLS_DIR)/bin/linux_arm64:$$PATH" protoc -I api/v1 --go_out=api/v1 --go_opt=paths=source_relative --go-grpc_out=api/v1 --go-grpc_opt=paths=source_relative api/v1/wiretire.proto'
