package androidbridge

import (
	"testing"
	"time"

	"wiretire/internal/pki"
)

func TestParseInviteAndEntryRestriction(t *testing.T) {
	b := pki.InviteBundle{
		Version:           1,
		NetworkID:         "net-android-test",
		InviteID:          "inv-123",
		InviteToken:       "secret-token-for-test-only",
		Kind:              "device",
		TargetUserID:      "alice",
		Endpoint:          "192.0.2.11:7443",
		ServerFingerprint: "abcd1234",
		ExpiresAt:         time.Now().UTC().Add(5 * time.Minute),
	}
	uri, err := b.EncodeManual()
	if err != nil {
		t.Fatalf("EncodeManual: %v", err)
	}
	eng := &Engine{}
	prev, err := eng.ParseInvite(uri)
	if err != nil {
		t.Fatalf("ParseInvite: %v", err)
	}
	if prev.NetworkID != "net-android-test" || prev.Endpoint != "192.0.2.11:7443" || prev.ServerFingerprint != "abcd1234" || prev.Expired {
		t.Fatalf("unexpected InvitePreview: %+v", prev)
	}

	// Entry-only enforcement (M12.4): foreign leader/Exit endpoints must be rejected.
	if !endpointAllowed("192.0.2.11:20000", []string{"192.0.2.11"}) {
		t.Fatal("expected entry IP 192.0.2.11 to be allowed")
	}
	if endpointAllowed("198.51.100.21:51820", []string{"192.0.2.11"}) {
		t.Fatal("expected foreign Exit IP 198.51.100.21 to be rejected when pinned to 192.0.2.11")
	}
}
