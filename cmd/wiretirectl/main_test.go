package main

import (
	"testing"
)

func TestExtractGlobalFlags(t *testing.T) {
	opts, rest := extractGlobalFlags([]string{"--system", "--json", "--socket", "/run/wiretire/daemon.sock", "connect", "work", "--socks", "1081"})
	if opts.mode != "system" || !opts.jsonOut || opts.socket != "/run/wiretire/daemon.sock" {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	if len(rest) != 4 || rest[0] != "connect" || rest[1] != "work" {
		t.Fatalf("unexpected rest: %+v", rest)
	}

	// Ensure --system after 'connect' stays in subcommand args for primary OS System VPN mode!
	opts2, rest2 := extractGlobalFlags([]string{"--socket", "/run/wiretire/daemon.sock", "connect", "daily", "--system", "--autostart"})
	if opts2.mode != "auto" {
		t.Fatalf("expected mode=auto when --system is passed to connect, got %q", opts2.mode)
	}
	if len(rest2) != 4 || rest2[2] != "--system" {
		t.Fatalf("expected --system preserved for connect subcommand, got %+v", rest2)
	}
}
