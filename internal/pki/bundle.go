package pki

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	bootstrapURIPrefix = "wiretire-bootstrap://v1/"
	inviteURIPrefix    = "wiretire-invite://v1/"
)

// BootstrapBundle carries the one-time initial owner bootstrap parameters out-of-band.
// QR and manual entry use the exact same encoded payload string.
type BootstrapBundle struct {
	Version           int       `json:"v"`
	NetworkID         string    `json:"network_id"`
	NodeID            string    `json:"node_id"`
	Endpoint          string    `json:"endpoint"`
	ServerFingerprint string    `json:"server_fingerprint"`
	BootstrapToken    string    `json:"bootstrap_token"`
	ExpiresAt         time.Time `json:"expires_at"`
}

func (b BootstrapBundle) EncodeManual() (string, error) {
	if b.Version == 0 {
		b.Version = 1
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	return bootstrapURIPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// EncodeQRPayload returns the exact same canonical payload as manual entry.
func (b BootstrapBundle) EncodeQRPayload() (string, error) {
	return b.EncodeManual()
}

func DecodeBootstrapBundle(input string) (BootstrapBundle, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return BootstrapBundle{}, errors.New("empty bootstrap bundle")
	}
	var raw []byte
	var err error
	if strings.HasPrefix(s, bootstrapURIPrefix) {
		raw, err = base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, bootstrapURIPrefix))
		if err != nil {
			return BootstrapBundle{}, fmt.Errorf("decode bootstrap URI: %w", err)
		}
	} else {
		raw = []byte(s)
	}
	var b BootstrapBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return BootstrapBundle{}, fmt.Errorf("parse bootstrap bundle: %w", err)
	}
	if b.NetworkID == "" || b.NodeID == "" || b.Endpoint == "" || b.ServerFingerprint == "" || b.BootstrapToken == "" {
		return BootstrapBundle{}, errors.New("bootstrap bundle is missing required fields")
	}
	return b, nil
}

// InviteBundle carries a one-time device or node enrollment invitation.
// QR and manual input encode the exact same canonical representation.
// Endpoints and CAPubKey allow the invitee to connect via ANY reachable cluster node.
type InviteBundle struct {
	Version           int       `json:"v"`
	NetworkID         string    `json:"network_id"`
	InviteID          string    `json:"invite_id"`
	InviteToken       string    `json:"invite_token"`
	Kind              string    `json:"kind"` // "device" | "node"
	TargetUserID      string    `json:"target_user_id,omitempty"`
	TargetDeviceID    string    `json:"target_device_id,omitempty"`
	Endpoint          string    `json:"endpoint"`
	Endpoints         []string  `json:"endpoints,omitempty"`
	ServerFingerprint string    `json:"server_fingerprint"`
	CAPubKey          string    `json:"ca_pub,omitempty"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// AllEndpoints returns the deduplicated list of candidate control-plane endpoints in priority order.
func (b InviteBundle) AllEndpoints() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		ep := strings.TrimSpace(raw)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	add(b.Endpoint)
	for _, ep := range b.Endpoints {
		add(ep)
	}
	return out
}

// ExtractCAPubKeyBase64 extracts the compact 32-byte Ed25519 public key from a CA certificate PEM
// as a 43-character raw base64url string for embedding in multi-node invites.
func ExtractCAPubKeyBase64(caCertPEM []byte) (string, error) {
	cert, err := ParseCertificatePEM(caCertPEM)
	if err != nil {
		return "", err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return "", errors.New("CA certificate does not carry an Ed25519 public key")
	}
	return base64.RawURLEncoding.EncodeToString(pub), nil
}

// VerifyNodeCertWithCAPubKey cryptographically verifies that cert is a non-expired KindNode ServerAuth
// leaf certificate for expectedNetworkID signed by the 32-byte Ed25519 CA public key caPubBase64.
func VerifyNodeCertWithCAPubKey(cert *x509.Certificate, caPubBase64, expectedNetworkID string, now time.Time) error {
	if cert == nil {
		return errors.New("nil server certificate")
	}
	if cert.IsCA {
		return errors.New("CA certificate cannot be used as a server leaf")
	}
	rawPub, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(caPubBase64))
	if err != nil || len(rawPub) != ed25519.PublicKeySize {
		return errors.New("invalid ca_pub Ed25519 key")
	}
	if cert.SignatureAlgorithm != x509.PureEd25519 {
		return fmt.Errorf("unexpected server cert signature algorithm %s", cert.SignatureAlgorithm)
	}
	if !ed25519.Verify(ed25519.PublicKey(rawPub), cert.RawTBSCertificate, cert.Signature) {
		return errors.New("server certificate signature does not match network CA")
	}
	if now.Before(cert.NotBefore.Add(-2*time.Minute)) || now.After(cert.NotAfter) {
		return fmt.Errorf("server certificate is outside validity window (%s .. %s)",
			cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
	}
	if !hasExtKeyUsage(cert, x509.ExtKeyUsageServerAuth) {
		return errors.New("server certificate lacks ExtKeyUsageServerAuth")
	}
	u, err := findWireTireURI(cert.URIs)
	if err != nil {
		return err
	}
	kind, netID, _, _, nodeID, err := parseIdentityURI(u)
	if err != nil {
		return err
	}
	if kind != KindNode || nodeID == "" {
		return fmt.Errorf("expected KindNode server certificate, got %s", kind)
	}
	if expectedNetworkID != "" && netID != expectedNetworkID {
		return fmt.Errorf("server certificate network_id %q != expected %q", netID, expectedNetworkID)
	}
	return nil
}

func (b InviteBundle) EncodeManual() (string, error) {
	if b.Version == 0 {
		b.Version = 1
	}
	b.Endpoint = strings.TrimSpace(b.Endpoint)
	if !b.ExpiresAt.IsZero() {
		b.ExpiresAt = b.ExpiresAt.UTC().Truncate(time.Second)
	}
	if len(b.Endpoints) > 0 {
		seen := map[string]bool{}
		if b.Endpoint != "" {
			seen[b.Endpoint] = true
		}
		var compact []string
		for _, rawEP := range b.Endpoints {
			ep := strings.TrimSpace(rawEP)
			if ep != "" && !seen[ep] {
				seen[ep] = true
				compact = append(compact, ep)
			}
		}
		b.Endpoints = compact
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	return inviteURIPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// EncodeQRPayload returns the exact same canonical string as EncodeManual so QR and manual entry are identical.
func (b InviteBundle) EncodeQRPayload() (string, error) {
	return b.EncodeManual()
}

func DecodeInviteBundle(input string) (InviteBundle, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return InviteBundle{}, errors.New("empty invite bundle")
	}
	var raw []byte
	var err error
	if strings.HasPrefix(s, inviteURIPrefix) {
		raw, err = base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, inviteURIPrefix))
		if err != nil {
			return InviteBundle{}, fmt.Errorf("decode invite URI: %w", err)
		}
	} else {
		raw = []byte(s)
	}
	var b InviteBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return InviteBundle{}, fmt.Errorf("parse invite bundle: %w", err)
	}
	if b.NetworkID == "" || b.InviteID == "" || b.InviteToken == "" || b.Kind == "" || b.Endpoint == "" || b.ServerFingerprint == "" {
		return InviteBundle{}, errors.New("invite bundle is missing required fields")
	}
	return b, nil
}
