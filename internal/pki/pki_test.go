package pki

import (
	"crypto/x509"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCAAndTypedCertificates(t *testing.T) {
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)

	ca, err := NewCA("net-alpha", now, DefaultCALifetime)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	foreignCA, err := NewCA("net-alpha", now, DefaultCALifetime)
	if err != nil {
		t.Fatalf("NewCA foreign: %v", err)
	}

	// Device CSR + sign + verify.
	_, devPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	devCSR, err := CreateDeviceCSR(devPriv, "net-alpha", "owner", "desktop-1")
	if err != nil {
		t.Fatalf("CreateDeviceCSR: %v", err)
	}
	devCertPEM, devCert, err := ca.SignDeviceCSR(devCSR, "owner", "desktop-1", now, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignDeviceCSR: %v", err)
	}
	roots := []string{string(ca.CertPEM)}

	princ, err := VerifyCertificate(devCert, roots, "net-alpha", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("VerifyCertificate(device): %v", err)
	}
	if princ.Kind != KindDevice || princ.UserID != "owner" || princ.DeviceID != "desktop-1" || princ.NetworkID != "net-alpha" {
		t.Fatalf("unexpected device principal: %+v", princ)
	}

	// Foreign CA rejected.
	if _, err := VerifyCertificate(devCert, []string{string(foreignCA.CertPEM)}, "net-alpha", now.Add(time.Hour)); err == nil {
		t.Fatal("expected foreign CA cert verification to fail")
	}

	// Wrong network_id rejected.
	if _, err := VerifyCertificate(devCert, roots, "net-beta", now.Add(time.Hour)); err == nil {
		t.Fatal("expected wrong network_id verification to fail")
	}

	// Expired cert rejected.
	if _, err := VerifyCertificate(devCert, roots, "net-alpha", now.Add(25*time.Hour)); err == nil {
		t.Fatal("expected expired cert verification to fail")
	}

	// CA cert cannot be used as leaf identity.
	if _, err := VerifyCertificate(ca.Cert, roots, "net-alpha", now.Add(time.Hour)); err == nil {
		t.Fatal("expected CA cert as leaf to be rejected")
	}

	// Node CSR + sign + verify.
	_, nodePriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	nodeCSR, err := CreateNodeCSR(nodePriv, "net-alpha", "relay-a", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("CreateNodeCSR: %v", err)
	}
	_, nodeCert, err := ca.SignNodeCSR(nodeCSR, "relay-a", nil, nil, now, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCSR: %v", err)
	}
	nodePrinc, err := VerifyCertificate(nodeCert, roots, "net-alpha", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("VerifyCertificate(node): %v", err)
	}
	if nodePrinc.Kind != KindNode || nodePrinc.NodeID != "relay-a" {
		t.Fatalf("unexpected node principal: %+v", nodePrinc)
	}

	// Device CSR cannot be signed as Node CSR, and Node CSR cannot be signed as Device CSR.
	if _, _, err := ca.SignNodeCSR(devCSR, "desktop-1", nil, nil, now, time.Hour); err == nil {
		t.Fatal("expected device CSR to be rejected by SignNodeCSR")
	}
	if _, _, err := ca.SignDeviceCSR(nodeCSR, "owner", "relay-a", now, time.Hour); err == nil {
		t.Fatal("expected node CSR to be rejected by SignDeviceCSR")
	}

	// InspectCertPEM checks expiry and expiringSoon.
	stOK, err := InspectCertPEM(devCertPEM, now.Add(time.Hour), 2*time.Hour)
	if err != nil || stOK.Expired || stOK.ExpiringSoon {
		t.Fatalf("unexpected InspectCertPEM ok: %+v err=%v", stOK, err)
	}
	stSoon, err := InspectCertPEM(devCertPEM, now.Add(23*time.Hour), 2*time.Hour)
	if err != nil || stSoon.Expired || !stSoon.ExpiringSoon {
		t.Fatalf("unexpected InspectCertPEM soon: %+v err=%v", stSoon, err)
	}
	stExp, err := InspectCertPEM(devCertPEM, now.Add(25*time.Hour), 2*time.Hour)
	if err != nil || !stExp.Expired {
		t.Fatalf("unexpected InspectCertPEM expired: %+v err=%v", stExp, err)
	}
}

func TestTamperedCSRRejected(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := CreateDeviceCSR(priv, "net-1", "owner", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte inside the base64 body to break signature.
	s := string(csrPEM)
	idx := strings.Index(s, "\n") + 10
	tampered := []byte(s)
	if tampered[idx] == 'A' {
		tampered[idx] = 'B'
	} else {
		tampered[idx] = 'A'
	}
	if _, err := VerifyCSR(tampered); err == nil {
		t.Fatal("expected tampered CSR to fail verification")
	}
}

func TestEncryptedCABackupRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	ca, err := NewCA("net-backup", now, DefaultCALifetime)
	if err != nil {
		t.Fatal(err)
	}
	rawKeyPEM, err := MarshalPrivateKeyPEM(ca.Key)
	if err != nil {
		t.Fatal(err)
	}

	// Short passphrase rejected.
	if _, err := ExportEncryptedCA(ca, "short", now); err == nil {
		t.Fatal("expected short passphrase to be rejected")
	}

	enc, err := ExportEncryptedCA(ca, "correct-horse-battery-staple", now)
	if err != nil {
		t.Fatalf("ExportEncryptedCA: %v", err)
	}
	// Must NOT contain raw private key markers or plaintext key bytes.
	if strings.Contains(string(enc), "BEGIN "+"PRIVATE KEY") || strings.Contains(string(enc), string(rawKeyPEM)) {
		t.Fatal("encrypted CA backup leaked plaintext private key!")
	}

	// Wrong passphrase fails.
	if _, err := ImportEncryptedCA(enc, "wrong-passphrase-123"); err == nil {
		t.Fatal("expected wrong passphrase to fail decryption")
	}

	// Correct passphrase restores identical CA.
	restored, err := ImportEncryptedCA(enc, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("ImportEncryptedCA: %v", err)
	}
	if restored.NetworkID != ca.NetworkID || !restored.Key.Equal(ca.Key) || !restored.Cert.Equal(ca.Cert) {
		t.Fatal("restored CA differs from original")
	}

	// Verify restored CA can still sign certificates verified by original CA cert.
	_, devPriv, _ := GenerateKeyPair()
	csr, _ := CreateDeviceCSR(devPriv, "net-backup", "owner", "dev2")
	_, cert, err := restored.SignDeviceCSR(csr, "owner", "dev2", now, time.Hour)
	if err != nil {
		t.Fatalf("restored CA SignDeviceCSR: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("cert signed by restored CA failed verification: %v", err)
	}
}

func TestInviteAndBootstrapBundlesQRMatchesManual(t *testing.T) {
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)

	bb := BootstrapBundle{
		Version:           1,
		NetworkID:         "net-1",
		NodeID:            "relay-a",
		Endpoint:          "127.0.0.1:7443",
		ServerFingerprint: "deadbeef",
		BootstrapToken:    "tok-secret",
		ExpiresAt:         now.Add(5 * time.Minute),
	}
	bManual, err := bb.EncodeManual()
	if err != nil {
		t.Fatal(err)
	}
	bQR, err := bb.EncodeQRPayload()
	if err != nil {
		t.Fatal(err)
	}
	if bManual != bQR {
		t.Fatalf("bootstrap QR and manual payloads differ: %q vs %q", bQR, bManual)
	}
	bDec, err := DecodeBootstrapBundle(bManual)
	if err != nil || bDec.BootstrapToken != bb.BootstrapToken || bDec.ServerFingerprint != bb.ServerFingerprint {
		t.Fatalf("DecodeBootstrapBundle: %+v err=%v", bDec, err)
	}

	ib := InviteBundle{
		Version:           1,
		NetworkID:         "net-1",
		InviteID:          "inv-123",
		InviteToken:       "inv-secret",
		Kind:              "device",
		TargetUserID:      "owner",
		Endpoint:          "127.0.0.1:7443",
		ServerFingerprint: "cafebabe",
		ExpiresAt:         now.Add(5 * time.Minute),
	}
	iManual, err := ib.EncodeManual()
	if err != nil {
		t.Fatal(err)
	}
	iQR, err := ib.EncodeQRPayload()
	if err != nil {
		t.Fatal(err)
	}
	if iManual != iQR {
		t.Fatalf("invite QR and manual payloads differ: %q vs %q", iQR, iManual)
	}
	iDec, err := DecodeInviteBundle(iQR)
	if err != nil || iDec.InviteID != ib.InviteID || iDec.InviteToken != ib.InviteToken {
		t.Fatalf("DecodeInviteBundle: %+v err=%v", iDec, err)
	}

	// Verify multi-node invite deduplicates primary Endpoint from Endpoints and truncates sub-second timestamps for compact QR codes.
	multi := InviteBundle{
		Version:           1,
		NetworkID:         "net-1",
		InviteID:          "inv-multi",
		InviteToken:       "tok-multi",
		Kind:              "device",
		TargetUserID:      "user-1",
		Endpoint:          "198.51.100.10:7443",
		Endpoints:         []string{"198.51.100.10:7443", "198.51.100.11:7443", "203.0.113.12:7443", "198.51.100.11:7443"},
		ServerFingerprint: "cafebabe",
		ExpiresAt:         now.Add(5*time.Minute + 456789123*time.Nanosecond),
	}
	mURI, err := multi.EncodeManual()
	if err != nil {
		t.Fatalf("multi.EncodeManual: %v", err)
	}
	mDec, err := DecodeInviteBundle(mURI)
	if err != nil {
		t.Fatalf("DecodeInviteBundle(multi): %v", err)
	}
	if len(mDec.Endpoints) != 2 || mDec.Endpoints[0] != "198.51.100.11:7443" || mDec.Endpoints[1] != "203.0.113.12:7443" {
		t.Fatalf("expected deduplicated fallback endpoints excluding primary, got %+v", mDec.Endpoints)
	}
	if mDec.ExpiresAt.Nanosecond() != 0 {
		t.Fatalf("expected whole-second ExpiresAt for compact QR encoding, got %v", mDec.ExpiresAt)
	}
}
