.PHONY: help build install uninstall build-linux-arm64 build-linux-amd64 build-linux-deb build-windows-amd64 build-windows-msi build-macos-pkg build-macos-dmg build-android-bridge android-release-keygen build-android-apk build-android-apk-debug release-manifest build-release build-darwin-arm64 test test-unit check-secrets lab-up lab-m00 lab-m01 lab-m01-perf lab-m03 lab-m04 lab-m05 lab-m05-recheck lab-vps-bench lab-vps512-bench lab-m06 lab-m07 lab-m08 lab-m09-demo lab-m09 lab-m10 verify-m03 lab-clean proto

.PHONY: apt-keygen apt-repo test-apt

WIRETIRE_VERSION ?= $(shell tr -d '[:space:]' < VERSION)
WIRETIRE_UPDATE_URL ?= https://yuriytaranov.github.io/wiretire/release.json
GO_LDFLAGS := -X wiretire/internal/buildinfo.Version=$(WIRETIRE_VERSION) -X wiretire/internal/buildinfo.DefaultUpdateURL=$(WIRETIRE_UPDATE_URL)
ANDROID_SIGNING_ENV ?= $(HOME)/.config/wiretire-release/android-signing.env

LIMA_VM ?= wiretire-lab
BIN_DIR ?= bin
PREFIX ?= /usr/local
DESTDIR ?=

help:
	@echo "WireTire v$(WIRETIRE_VERSION) targets:"
	@echo "  make test-unit              Run unprivileged Go unit tests with -race"
	@echo "  make build                  Build host binaries (client, GUI, wiretirectl, server) into ./$(BIN_DIR)"
	@echo "  make install                Install WireTire client/GUI/CLI from source into $(DESTDIR)$(PREFIX)"
	@echo "  make uninstall              Remove files installed by make install from $(DESTDIR)$(PREFIX)"
	@echo "  make build-macos-pkg        Build signed/packaged macOS installer into ./dist/macos/wiretire-macos-$(WIRETIRE_VERSION)-<arch>.pkg"
	@echo "  make build-macos-dmg        Build macOS disk image into ./dist/macos/wiretire-macos-$(WIRETIRE_VERSION)-<arch>.dmg"
	@echo "  make build-windows-msi      Cross-build Windows installer into ./dist/windows/wiretire-windows-$(WIRETIRE_VERSION)-amd64.msi"
	@echo "  make build-linux-deb        Build Debian/Ubuntu .deb packages (amd64 & arm64) into ./dist/linux"
	@echo "  make apt-keygen             Create or re-export the local APT signing key (public key in docs/wiretire.asc)"
	@echo "  make apt-repo               Sign a flat GitHub Releases index from existing .deb files into ./dist/apt"
	@echo "  make test-apt               Test signed APT installation and upgrades in a temporary Linux root"
	@echo "  make android-release-keygen Generate 60-year Android release signing keystore outside repo (~/.config/wiretire-release/)"
	@echo "  make build-android-apk      Build release-signed Android APK into ./dist/android/wiretire-android-$(WIRETIRE_VERSION).apk"
	@echo "  make release-manifest       Generate ./dist/SHA256SUMS.txt and ./docs/release.json for GitHub Pages"
	@echo "  make build-release          Build all release distributions, signed APT index and release.json"
	@echo "  make build-linux-arm64      Cross-compile Linux arm64 binaries"
	@echo "  make build-linux-amd64      Cross-compile Linux amd64 binaries"
	@echo "  make build-darwin-arm64     Cross-compile macOS arm64 binaries"
	@echo "  make build-windows-amd64    Cross-compile Windows amd64 binaries"
	@echo "  make check-secrets          Verify no private keys or personal host paths in repo"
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
	go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/wiretire-server ./cmd/wiretire-server
	go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/wiretire ./cmd/wiretire
	go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/wiretirectl ./cmd/wiretirectl
	go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/wiretire-desktop ./cmd/wiretire-desktop
	go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/wiretire-syshelper ./cmd/wiretire-syshelper
	go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/wiretire-lab-tool ./cmd/wiretire-lab-tool
	@if [ "$$(uname -s)" = "Darwin" ] && command -v swiftc >/dev/null 2>&1; then \
		swiftc -O -parse-as-library packaging/macos/Sources/*.swift -o $(BIN_DIR)/WireTireMacHost; \
	fi

install: build install-files

install-files:
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 0755 $(BIN_DIR)/wiretire "$(DESTDIR)$(PREFIX)/bin/wiretire"
	install -m 0755 $(BIN_DIR)/wiretirectl "$(DESTDIR)$(PREFIX)/bin/wiretirectl"
	install -m 0755 $(BIN_DIR)/wiretire-desktop "$(DESTDIR)$(PREFIX)/bin/wiretire-desktop"
	install -m 0755 $(BIN_DIR)/wiretire-server "$(DESTDIR)$(PREFIX)/bin/wiretire-server"
	@if [ -f "$(BIN_DIR)/WireTireMacHost" ]; then \
		install -m 0755 $(BIN_DIR)/WireTireMacHost "$(DESTDIR)$(PREFIX)/bin/WireTireMacHost"; \
	fi
	@if [ "$$(uname -s)" = "Linux" ]; then \
		install -d "$(DESTDIR)$(PREFIX)/libexec/wiretire"; \
		install -m 0755 $(BIN_DIR)/wiretire-syshelper "$(DESTDIR)$(PREFIX)/libexec/wiretire/wiretire-syshelper"; \
		install -d "$(DESTDIR)$(PREFIX)/share/applications" \
		           "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps" \
		           "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/status" \
		           "$(DESTDIR)$(PREFIX)/share/icons/hicolor/48x48/apps" \
		           "$(DESTDIR)$(PREFIX)/share/icons/hicolor/128x128/apps" \
		           "$(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps"; \
		sed 's|/usr/bin/wiretire-desktop|$(PREFIX)/bin/wiretire-desktop|g' packaging/linux/desktop/wiretire.desktop > "$(DESTDIR)$(PREFIX)/share/applications/wiretire.desktop"; \
		chmod 0644 "$(DESTDIR)$(PREFIX)/share/applications/wiretire.desktop"; \
		install -m 0644 packaging/linux/desktop/wiretire.svg "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/wiretire.svg"; \
		install -m 0644 packaging/linux/desktop/wiretire-symbolic.svg "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/wiretire-symbolic.svg"; \
		install -m 0644 packaging/linux/desktop/wiretire-symbolic.svg "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/status/wiretire-symbolic.svg"; \
		install -m 0644 packaging/linux/desktop/wiretire-active.svg "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/status/wiretire-active.svg"; \
		install -m 0644 packaging/linux/desktop/wiretire-48.png "$(DESTDIR)$(PREFIX)/share/icons/hicolor/48x48/apps/wiretire.png"; \
		install -m 0644 packaging/linux/desktop/wiretire-128.png "$(DESTDIR)$(PREFIX)/share/icons/hicolor/128x128/apps/wiretire.png"; \
		install -m 0644 packaging/linux/desktop/wiretire-256.png "$(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/wiretire.png"; \
		install -d "$(DESTDIR)$(PREFIX)/share/plasma/plasmoids/org.wiretire.plasma/contents/ui"; \
		install -m 0644 packaging/linux/kde/org.wiretire.plasma/metadata.json "$(DESTDIR)$(PREFIX)/share/plasma/plasmoids/org.wiretire.plasma/metadata.json"; \
		install -m 0644 packaging/linux/kde/org.wiretire.plasma/contents/ui/main.qml "$(DESTDIR)$(PREFIX)/share/plasma/plasmoids/org.wiretire.plasma/contents/ui/main.qml"; \
		install -d "$(DESTDIR)$(PREFIX)/share/gnome-shell/extensions/wiretire@wiretire.io"; \
		install -m 0644 packaging/linux/gnome/wiretire@wiretire.io/metadata.json "$(DESTDIR)$(PREFIX)/share/gnome-shell/extensions/wiretire@wiretire.io/metadata.json"; \
		install -m 0644 packaging/linux/gnome/wiretire@wiretire.io/extension.js "$(DESTDIR)$(PREFIX)/share/gnome-shell/extensions/wiretire@wiretire.io/extension.js"; \
	fi
	@echo "Installed WireTire binaries to $(DESTDIR)$(PREFIX)/bin"
	@if [ -z "$(DESTDIR)" ]; then \
		echo "Registering WireTire OS background service (--mode auto: system if root/admin, else user)..."; \
		"$(PREFIX)/bin/wiretire" service install --mode auto || true; \
	fi

uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/wiretire" \
	      "$(DESTDIR)$(PREFIX)/bin/wiretirectl" \
	      "$(DESTDIR)$(PREFIX)/bin/wiretire-desktop" \
	      "$(DESTDIR)$(PREFIX)/bin/wiretire-server" \
	      "$(DESTDIR)$(PREFIX)/bin/WireTireMacHost" \
	      "$(DESTDIR)$(PREFIX)/libexec/wiretire/wiretire-syshelper" \
	      "$(DESTDIR)$(PREFIX)/share/applications/wiretire.desktop" \
	      "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/wiretire.svg" \
	      "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/wiretire-symbolic.svg" \
	      "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/status/wiretire-symbolic.svg" \
	      "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/status/wiretire-active.svg" \
	      "$(DESTDIR)$(PREFIX)/share/icons/hicolor/48x48/apps/wiretire.png" \
	      "$(DESTDIR)$(PREFIX)/share/icons/hicolor/128x128/apps/wiretire.png" \
	      "$(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/wiretire.png"
	rm -rf "$(DESTDIR)$(PREFIX)/share/plasma/plasmoids/org.wiretire.plasma" \
	       "$(DESTDIR)$(PREFIX)/share/gnome-shell/extensions/wiretire@wiretire.io"

build-linux-arm64:
	mkdir -p $(BIN_DIR)/linux-arm64
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-arm64/wiretire-server ./cmd/wiretire-server
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-arm64/wiretire ./cmd/wiretire
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-arm64/wiretirectl ./cmd/wiretirectl
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-arm64/wiretire-desktop ./cmd/wiretire-desktop
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-arm64/wiretire-syshelper ./cmd/wiretire-syshelper
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-arm64/wiretire-lab-tool ./cmd/wiretire-lab-tool

build-linux-amd64:
	mkdir -p $(BIN_DIR)/linux-amd64
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-amd64/wiretire-server ./cmd/wiretire-server
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-amd64/wiretire ./cmd/wiretire
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-amd64/wiretirectl ./cmd/wiretirectl
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-amd64/wiretire-desktop ./cmd/wiretire-desktop
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-amd64/wiretire-syshelper ./cmd/wiretire-syshelper
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/linux-amd64/wiretire-lab-tool ./cmd/wiretire-lab-tool

build-windows-amd64:
	mkdir -p $(BIN_DIR)/windows-amd64
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/windows-amd64/wiretire.exe ./cmd/wiretire
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/windows-amd64/wiretirectl.exe ./cmd/wiretirectl
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-H windowsgui $(GO_LDFLAGS)" -o $(BIN_DIR)/windows-amd64/wiretire-desktop.exe ./cmd/wiretire-desktop
	go run ./packaging/icons/gen.go --windows-ico $(BIN_DIR)/windows-amd64/wiretire.ico --windows-msi-bitmaps $(BIN_DIR)/windows-amd64

build-macos-pkg:
	chmod +x packaging/macos/build-pkg.sh
	WIRETIRE_VERSION="$(WIRETIRE_VERSION)" WIRETIRE_UPDATE_URL="$(WIRETIRE_UPDATE_URL)" bash packaging/macos/build-pkg.sh

build-macos-dmg:
	chmod +x packaging/macos/build-dmg.sh
	WIRETIRE_VERSION="$(WIRETIRE_VERSION)" WIRETIRE_UPDATE_URL="$(WIRETIRE_UPDATE_URL)" bash packaging/macos/build-dmg.sh

build-windows-msi: build-windows-amd64 lab-up
	chmod +x packaging/windows/build-msi.sh
	limactl shell $(LIMA_VM) -- bash -lc 'if ! command -v wixl >/dev/null 2>&1 || ! command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1; then sudo apt-get update && sudo apt-get install -y --no-install-recommends wixl msitools g++-mingw-w64-x86-64-posix; fi && WIRETIRE_VERSION="$(WIRETIRE_VERSION)" bash "$(CURDIR)/packaging/windows/build-msi.sh"'

build-linux-deb: build-linux-amd64 build-linux-arm64 lab-up
	chmod +x packaging/linux/build-deb.sh
	limactl shell $(LIMA_VM) -- env WIRETIRE_VERSION="$(WIRETIRE_VERSION)" bash "$(CURDIR)/packaging/linux/build-deb.sh"

build-android-bridge:
	chmod +x packaging/android/build-bridge.sh
	WIRETIRE_VERSION="$(WIRETIRE_VERSION)" WIRETIRE_UPDATE_URL="$(WIRETIRE_UPDATE_URL)" bash packaging/android/build-bridge.sh

android-release-keygen:
	chmod +x packaging/android/gen-release-keystore.sh
	bash packaging/android/gen-release-keystore.sh

build-android-apk: build-android-bridge
	@export JAVA_HOME="$${JAVA_HOME:-$$( [ -d /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home ] && echo /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home || echo "" )}"; \
	export ANDROID_SDK_ROOT="$${ANDROID_SDK_ROOT:-$$( [ -d /opt/homebrew/share/android-commandlinetools ] && echo /opt/homebrew/share/android-commandlinetools || echo "$$HOME/Library/Android/sdk" )}"; \
	if [ -z "$${WIRETIRE_ANDROID_KEYSTORE:-}" ] && [ -f "$(ANDROID_SIGNING_ENV)" ]; then \
		. "$(ANDROID_SIGNING_ENV)"; \
	fi; \
	export WIRETIRE_VERSION="$(WIRETIRE_VERSION)" WIRETIRE_UPDATE_URL="$(WIRETIRE_UPDATE_URL)"; \
	cd android && ./gradlew :app:testDebugUnitTest :app:assembleRelease --no-daemon
	mkdir -p dist/android
	cp android/app/build/outputs/apk/release/app-release.apk "dist/android/wiretire-android-$(WIRETIRE_VERSION).apk"
	(cd dist/android && shasum -a 256 "wiretire-android-$(WIRETIRE_VERSION).apk" > SHA256SUMS)
	ls -lh "dist/android/wiretire-android-$(WIRETIRE_VERSION).apk"

build-android-apk-debug: build-android-bridge
	@export JAVA_HOME="$${JAVA_HOME:-$$( [ -d /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home ] && echo /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home || echo "" )}"; \
	export ANDROID_SDK_ROOT="$${ANDROID_SDK_ROOT:-$$( [ -d /opt/homebrew/share/android-commandlinetools ] && echo /opt/homebrew/share/android-commandlinetools || echo "$$HOME/Library/Android/sdk" )}"; \
	export WIRETIRE_VERSION="$(WIRETIRE_VERSION)" WIRETIRE_UPDATE_URL="$(WIRETIRE_UPDATE_URL)"; \
	cd android && ./gradlew :app:testDebugUnitTest :app:assembleDebug --no-daemon

release-manifest:
	WIRETIRE_VERSION="$(WIRETIRE_VERSION)" go run ./packaging/release/gen_manifest.go

apt-keygen:
	bash packaging/linux/apt-repo.sh keygen

apt-repo:
	WIRETIRE_VERSION="$(WIRETIRE_VERSION)" LIMA_VM="$(LIMA_VM)" bash packaging/linux/apt-repo.sh build

test-apt:
	python3 test/apt_repository.py

# Wait for all artifacts, including both architectures, even with make -j.
build-release: build-macos-pkg build-macos-dmg build-windows-msi build-linux-deb build-android-apk
	$(MAKE) apt-repo
	$(MAKE) release-manifest

build-darwin-arm64:
	mkdir -p $(BIN_DIR)/darwin-arm64
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/darwin-arm64/wiretire-server ./cmd/wiretire-server
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/darwin-arm64/wiretire ./cmd/wiretire
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/darwin-arm64/wiretirectl ./cmd/wiretirectl
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/darwin-arm64/wiretire-desktop ./cmd/wiretire-desktop
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/darwin-arm64/wiretire-syshelper ./cmd/wiretire-syshelper
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="$(GO_LDFLAGS)" -o $(BIN_DIR)/darwin-arm64/wiretire-lab-tool ./cmd/wiretire-lab-tool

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

lab-desktop-linux: build-linux-deb
	chmod +x test/lab/netns/desktop_linux_verify.sh
	limactl shell $(LIMA_VM) -- sudo bash "$(CURDIR)/test/lab/netns/desktop_linux_verify.sh"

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
