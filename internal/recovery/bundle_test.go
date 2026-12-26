package recovery

import (
	"bytes"
	"testing"
	"time"

	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/state"
)

func TestBackupBundleVerifyAndCorruptedRejection(t *testing.T) {
	now := time.Now().UTC()
	ca, err := pki.NewCA("net-rec-test", now, pki.DefaultCALifetime)
	if err != nil {
		t.Fatal(err)
	}
	m := state.NewMachine("net-rec-test", "owner")
	snapJSON, err := m.MarshalSnapshot()
	if err != nil {
		t.Fatal(err)
	}

	b, raw, err := BuildBackupBundle("net-rec-test", "gen-1", "relay-a", "0.1.0-dev", model.CurrentSchemaVersion, 0, now, snapJSON)
	if err != nil {
		t.Fatalf("BuildBackupBundle: %v", err)
	}
	if b.BundleSHA256 == "" || b.GenerationID != "gen-1" {
		t.Fatalf("unexpected bundle: %+v", b)
	}
	if _, _, err := VerifyBackupBundle(raw); err != nil {
		t.Fatalf("VerifyBackupBundle valid failed: %v", err)
	}

	// Corrupt single byte -> MUST be rejected!
	corrupted := bytes.Replace(raw, []byte("gen-1"), []byte("gen-9"), 1)
	if _, _, err := VerifyBackupBundle(corrupted); err == nil {
		t.Fatal("expected corrupted backup bundle to fail verification")
	}

	// Revocation receipt sign & verify
	recBytes, err := SignRevocationReceipt(ca, RevocationReceipt{
		NetworkID:         "net-rec-test",
		GenerationID:      "gen-1",
		DeviceID:          "dev-a",
		CommittedRevision: 15,
		Reason:            "post-snapshot compromise",
		RevokedAt:         now,
	})
	if err != nil {
		t.Fatalf("SignRevocationReceipt: %v", err)
	}
	rec, err := VerifyRevocationReceipt(recBytes, []string{string(ca.CertPEM)}, "net-rec-test", now)
	if err != nil || rec.DeviceID != "dev-a" {
		t.Fatalf("VerifyRevocationReceipt failed: rec=%+v err=%v", rec, err)
	}

	// Foreign CA must fail receipt verification
	foreignCA, _ := pki.NewCA("net-rec-test", now, pki.DefaultCALifetime)
	if _, err := VerifyRevocationReceipt(recBytes, []string{string(foreignCA.CertPEM)}, "net-rec-test", now); err == nil {
		t.Fatal("expected foreign CA receipt verification to fail")
	}
}
