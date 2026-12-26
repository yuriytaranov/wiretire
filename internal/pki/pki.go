package pki

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	URIScheme = "wiretire"

	OUCA     = "wiretire-ca"
	OUDevice = "wiretire-device"
	OUNode   = "wiretire-node"

	DefaultCALifetime     = 5 * 365 * 24 * time.Hour
	DefaultNodeLifetime   = 365 * 24 * time.Hour
	DefaultDeviceLifetime = 90 * 24 * time.Hour
)

type PrincipalKind string

const (
	KindCA     PrincipalKind = "ca"
	KindDevice PrincipalKind = "device"
	KindNode   PrincipalKind = "node"
)

// Principal is the verified identity extracted from an X.509 certificate.
type Principal struct {
	Kind                 PrincipalKind
	NetworkID            string
	UserID               string
	DeviceID             string
	NodeID               string
	PublicKeyFingerprint string
	CertFingerprint      string
	NotBefore            time.Time
	NotAfter             time.Time
}

// ParsedCSR holds verified metadata extracted from a PKCS#10 CSR after PoP check.
type ParsedCSR struct {
	Kind                 PrincipalKind
	NetworkID            string
	UserID               string
	DeviceID             string
	NodeID               string
	PublicKey            crypto.PublicKey
	PublicKeyFingerprint string
	DNSNames             []string
	IPAddresses          []net.IP
}

// CertStatus summarizes certificate identity and expiration state for diagnostics and CLI checks.
type CertStatus struct {
	Kind                 PrincipalKind `json:"kind"`
	NetworkID            string        `json:"network_id"`
	UserID               string        `json:"user_id,omitempty"`
	DeviceID             string        `json:"device_id,omitempty"`
	NodeID               string        `json:"node_id,omitempty"`
	PublicKeyFingerprint string        `json:"public_key_fingerprint"`
	CertFingerprint      string        `json:"cert_fingerprint"`
	NotBefore            time.Time     `json:"not_before"`
	NotAfter             time.Time     `json:"not_after"`
	Remaining            time.Duration `json:"remaining_ns"`
	Expired              bool          `json:"expired"`
	ExpiringSoon         bool          `json:"expiring_soon"`
}

// CA is the local administrative certificate authority kept on the owner's machine (never in Raft or VPS snapshots).
type CA struct {
	NetworkID string
	Cert      *x509.Certificate
	CertPEM   []byte
	Key       ed25519.PrivateKey
}

func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func GenerateToken() (rawToken string, hashHex string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate random token: %w", err)
	}
	rawToken = base64.RawURLEncoding.EncodeToString(buf)
	return rawToken, HashToken(rawToken), nil
}

func GenerateRandomID(prefix string) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random id: %w", err)
	}
	if prefix == "" {
		return hex.EncodeToString(buf), nil
	}
	return prefix + "-" + hex.EncodeToString(buf), nil
}

func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func MarshalPrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func ParsePrivateKeyPEM(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid private key PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	edKey, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected Ed25519 private key, got %T", k)
	}
	return edKey, nil
}

func ParseCertificatePEM(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func FingerprintPublicKey(pub crypto.PublicKey) (string, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:]), nil
}

func FingerprintCert(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func makeIdentityURI(networkID string, kind PrincipalKind, parts ...string) (*url.URL, error) {
	if networkID == "" || strings.Contains(networkID, "/") {
		return nil, fmt.Errorf("invalid network_id %q", networkID)
	}
	pathParts := make([]string, 0, len(parts)+1)
	pathParts = append(pathParts, string(kind))
	for _, p := range parts {
		if p == "" || strings.Contains(p, "/") {
			return nil, fmt.Errorf("invalid URI segment %q", p)
		}
		pathParts = append(pathParts, p)
	}
	return &url.URL{
		Scheme: URIScheme,
		Host:   networkID,
		Path:   "/" + strings.Join(pathParts, "/"),
	}, nil
}

func parseIdentityURI(u *url.URL) (kind PrincipalKind, networkID, userID, deviceID, nodeID string, err error) {
	if u == nil || u.Scheme != URIScheme || u.Host == "" {
		return "", "", "", "", "", errors.New("missing or invalid wiretire SAN URI")
	}
	networkID = u.Host
	segs := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	switch PrincipalKind(segs[0]) {
	case KindCA:
		if len(segs) != 1 {
			return "", "", "", "", "", fmt.Errorf("invalid ca URI path %q", u.Path)
		}
		return KindCA, networkID, "", "", "", nil
	case KindDevice:
		if len(segs) != 3 || segs[1] == "" || segs[2] == "" {
			return "", "", "", "", "", fmt.Errorf("invalid device URI path %q", u.Path)
		}
		return KindDevice, networkID, segs[1], segs[2], "", nil
	case KindNode:
		if len(segs) != 2 || segs[1] == "" {
			return "", "", "", "", "", fmt.Errorf("invalid node URI path %q", u.Path)
		}
		return KindNode, networkID, "", "", segs[1], nil
	default:
		return "", "", "", "", "", fmt.Errorf("unknown wiretire URI kind %q", segs[0])
	}
}

func findWireTireURI(uris []*url.URL) (*url.URL, error) {
	var found *url.URL
	for _, u := range uris {
		if u.Scheme == URIScheme {
			if found != nil {
				return nil, errors.New("multiple wiretire SAN URIs are forbidden")
			}
			found = u
		}
	}
	if found == nil {
		return nil, errors.New("no wiretire SAN URI present")
	}
	return found, nil
}

// GenerateBootstrapServerCert creates a temporary self-signed TLS certificate using the node's own private key.
// The owner verifies its SHA-256 fingerprint out-of-band before issuing the CA-signed node certificate.
func GenerateBootstrapServerCert(priv ed25519.PrivateKey, networkID, nodeID string, dnsNames []string, ips []net.IP, now time.Time, ttl time.Duration) ([]byte, string, error) {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, "", err
	}
	uri, err := makeIdentityURI(networkID, KindNode, nodeID)
	if err != nil {
		return nil, "", err
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		dnsNames = []string{"localhost"}
		ips = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         "wiretire-bootstrap:" + nodeID,
			OrganizationalUnit: []string{OUNode},
		},
		NotBefore:             now.Add(-1 * time.Minute).UTC(),
		NotAfter:              now.Add(ttl).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		URIs:                  []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, "", fmt.Errorf("create bootstrap server cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, FingerprintCert(cert), nil
}

// NewCA generates a fresh local administrative Certificate Authority for networkID.
func NewCA(networkID string, now time.Time, ttl time.Duration) (*CA, error) {
	if ttl <= 0 {
		ttl = DefaultCALifetime
	}
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	uri, err := makeIdentityURI(networkID, KindCA)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         "wiretire-ca:" + networkID,
			OrganizationalUnit: []string{OUCA},
		},
		NotBefore:             now.Add(-1 * time.Minute).UTC(),
		NotAfter:              now.Add(ttl).UTC(),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		URIs:                  []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &CA{
		NetworkID: networkID,
		Cert:      cert,
		CertPEM:   certPEM,
		Key:       priv,
	}, nil
}

// LoadCA loads an existing CA certificate and private key from PEM bytes and verifies they match.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	cert, err := ParseCertificatePEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("certificate is not a CA")
	}
	key, err := ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}
	certFP, err := FingerprintPublicKey(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	keyFP, err := FingerprintPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	if certFP != keyFP {
		return nil, errors.New("CA private key does not match CA certificate")
	}
	u, err := findWireTireURI(cert.URIs)
	if err != nil {
		return nil, err
	}
	kind, netID, _, _, _, err := parseIdentityURI(u)
	if err != nil || kind != KindCA {
		return nil, errors.New("CA certificate missing valid wiretire CA URI")
	}
	return &CA{
		NetworkID: netID,
		Cert:      cert,
		CertPEM:   certPEM,
		Key:       key,
	}, nil
}

// CreateDeviceCSR creates a standard PKCS#10 CSR with proof of possession for a user device.
func CreateDeviceCSR(priv ed25519.PrivateKey, networkID, userID, deviceID string) ([]byte, error) {
	uri, err := makeIdentityURI(networkID, KindDevice, userID, deviceID)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:         deviceID,
			OrganizationalUnit: []string{OUDevice},
		},
		URIs: []*url.URL{uri},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		return nil, fmt.Errorf("create device CSR: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// CreateNodeCSR creates a standard PKCS#10 CSR with proof of possession for a server node.
func CreateNodeCSR(priv ed25519.PrivateKey, networkID, nodeID string, dnsNames []string, ips []net.IP) ([]byte, error) {
	uri, err := makeIdentityURI(networkID, KindNode, nodeID)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:         nodeID,
			OrganizationalUnit: []string{OUNode},
		},
		DNSNames:    dnsNames,
		IPAddresses: ips,
		URIs:        []*url.URL{uri},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		return nil, fmt.Errorf("create node CSR: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// VerifyCSR parses a PKCS#10 CSR, verifies its proof-of-possession signature, and extracts its WireTire identity.
func VerifyCSR(csrPEM []byte) (*ParsedCSR, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR proof-of-possession signature invalid: %w", err)
	}
	u, err := findWireTireURI(csr.URIs)
	if err != nil {
		return nil, err
	}
	kind, netID, userID, deviceID, nodeID, err := parseIdentityURI(u)
	if err != nil {
		return nil, err
	}
	if kind != KindDevice && kind != KindNode {
		return nil, fmt.Errorf("CSR kind %q is not enrollable", kind)
	}
	fp, err := FingerprintPublicKey(csr.PublicKey)
	if err != nil {
		return nil, err
	}
	return &ParsedCSR{
		Kind:                 kind,
		NetworkID:            netID,
		UserID:               userID,
		DeviceID:             deviceID,
		NodeID:               nodeID,
		PublicKey:            csr.PublicKey,
		PublicKeyFingerprint: fp,
		DNSNames:             csr.DNSNames,
		IPAddresses:          csr.IPAddresses,
	}, nil
}

// SignDeviceCSR validates a device CSR and signs a client-auth-only X.509 certificate for it.
func (ca *CA) SignDeviceCSR(csrPEM []byte, expectedUserID, expectedDeviceID string, now time.Time, ttl time.Duration) ([]byte, *x509.Certificate, error) {
	parsed, err := VerifyCSR(csrPEM)
	if err != nil {
		return nil, nil, err
	}
	if parsed.Kind != KindDevice {
		return nil, nil, fmt.Errorf("expected device CSR, got %q", parsed.Kind)
	}
	if parsed.NetworkID != ca.NetworkID {
		return nil, nil, fmt.Errorf("CSR network_id %q != CA network_id %q", parsed.NetworkID, ca.NetworkID)
	}
	if expectedUserID != "" && parsed.UserID != expectedUserID {
		return nil, nil, fmt.Errorf("CSR user_id %q != expected %q", parsed.UserID, expectedUserID)
	}
	if expectedDeviceID != "" && parsed.DeviceID != expectedDeviceID {
		return nil, nil, fmt.Errorf("CSR device_id %q != expected %q", parsed.DeviceID, expectedDeviceID)
	}
	if ttl <= 0 {
		ttl = DefaultDeviceLifetime
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	uri, err := makeIdentityURI(ca.NetworkID, KindDevice, parsed.UserID, parsed.DeviceID)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         parsed.DeviceID,
			OrganizationalUnit: []string{OUDevice},
		},
		NotBefore:             now.Add(-1 * time.Minute).UTC(),
		NotAfter:              now.Add(ttl).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, parsed.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("sign device cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert, nil
}

// SignNodeKey signs a node server/client certificate for a verified node public key (e.g., during owner bootstrap).
func (ca *CA) SignNodeKey(pub crypto.PublicKey, nodeID string, dnsNames []string, ips []net.IP, now time.Time, ttl time.Duration) ([]byte, *x509.Certificate, error) {
	if ttl <= 0 {
		ttl = DefaultNodeLifetime
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	uri, err := makeIdentityURI(ca.NetworkID, KindNode, nodeID)
	if err != nil {
		return nil, nil, err
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		dnsNames = []string{"localhost"}
		ips = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         nodeID,
			OrganizationalUnit: []string{OUNode},
		},
		NotBefore:             now.Add(-1 * time.Minute).UTC(),
		NotAfter:              now.Add(ttl).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		URIs:                  []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("sign node cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert, nil
}

// SignNodeCSR validates a node CSR and signs a node certificate for it.
func (ca *CA) SignNodeCSR(csrPEM []byte, expectedNodeID string, extraDNS []string, extraIPs []net.IP, now time.Time, ttl time.Duration) ([]byte, *x509.Certificate, error) {
	parsed, err := VerifyCSR(csrPEM)
	if err != nil {
		return nil, nil, err
	}
	if parsed.Kind != KindNode {
		return nil, nil, fmt.Errorf("expected node CSR, got %q", parsed.Kind)
	}
	if parsed.NetworkID != ca.NetworkID {
		return nil, nil, fmt.Errorf("CSR network_id %q != CA network_id %q", parsed.NetworkID, ca.NetworkID)
	}
	if expectedNodeID != "" && parsed.NodeID != expectedNodeID {
		return nil, nil, fmt.Errorf("CSR node_id %q != expected %q", parsed.NodeID, expectedNodeID)
	}
	dnsNames := append([]string(nil), parsed.DNSNames...)
	dnsNames = append(dnsNames, extraDNS...)
	ips := append([]net.IP(nil), parsed.IPAddresses...)
	ips = append(ips, extraIPs...)
	return ca.SignNodeKey(parsed.PublicKey, parsed.NodeID, dnsNames, ips, now, ttl)
}

// VerifyCertificate strictly validates a leaf certificate against the network trust roots, clock, network ID, and purpose.
func VerifyCertificate(cert *x509.Certificate, trustRootsPEM []string, expectedNetworkID string, now time.Time) (*Principal, error) {
	if cert == nil {
		return nil, errors.New("nil certificate")
	}
	if cert.IsCA {
		return nil, errors.New("CA certificate cannot be used as a leaf identity")
	}
	if len(trustRootsPEM) == 0 {
		return nil, errors.New("no trust roots configured")
	}
	pool := x509.NewCertPool()
	for _, rootPEM := range trustRootsPEM {
		if !pool.AppendCertsFromPEM([]byte(rootPEM)) {
			return nil, errors.New("invalid trust root PEM")
		}
	}
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("certificate verification failed: %w", err)
	}

	u, err := findWireTireURI(cert.URIs)
	if err != nil {
		return nil, err
	}
	kind, netID, userID, deviceID, nodeID, err := parseIdentityURI(u)
	if err != nil {
		return nil, err
	}
	if expectedNetworkID != "" && netID != expectedNetworkID {
		return nil, fmt.Errorf("certificate network_id %q != expected %q", netID, expectedNetworkID)
	}

	hasClientAuth := hasExtKeyUsage(cert, x509.ExtKeyUsageClientAuth)
	hasServerAuth := hasExtKeyUsage(cert, x509.ExtKeyUsageServerAuth)

	switch kind {
	case KindDevice:
		if !hasOU(cert, OUDevice) || !hasClientAuth || hasServerAuth {
			return nil, errors.New("device certificate has invalid OU or ExtendedKeyUsage")
		}
	case KindNode:
		if !hasOU(cert, OUNode) || !hasServerAuth || !hasClientAuth {
			return nil, errors.New("node certificate has invalid OU or ExtendedKeyUsage")
		}
	default:
		return nil, fmt.Errorf("unsupported leaf certificate kind %q", kind)
	}

	pubFP, err := FingerprintPublicKey(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Principal{
		Kind:                 kind,
		NetworkID:            netID,
		UserID:               userID,
		DeviceID:             deviceID,
		NodeID:               nodeID,
		PublicKeyFingerprint: pubFP,
		CertFingerprint:      FingerprintCert(cert),
		NotBefore:            cert.NotBefore,
		NotAfter:             cert.NotAfter,
	}, nil
}

// VerifyTrustRoot validates that rootPEM is a valid self-signed WireTire CA cert for expectedNetworkID.
func VerifyTrustRoot(rootPEM []byte, expectedNetworkID string, now time.Time) (*x509.Certificate, error) {
	cert, err := ParseCertificatePEM(rootPEM)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA || !cert.BasicConstraintsValid {
		return nil, errors.New("trust root is not a valid CA certificate")
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, errors.New("trust root certificate is not valid at current time")
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return nil, fmt.Errorf("trust root self-signature invalid: %w", err)
	}
	u, err := findWireTireURI(cert.URIs)
	if err != nil {
		return nil, err
	}
	kind, netID, _, _, _, err := parseIdentityURI(u)
	if err != nil || kind != KindCA {
		return nil, errors.New("trust root missing valid wiretire CA URI")
	}
	if expectedNetworkID != "" && netID != expectedNetworkID {
		return nil, fmt.Errorf("trust root network_id %q != expected %q", netID, expectedNetworkID)
	}
	return cert, nil
}

// InspectCertPEM extracts identity metadata and expiry status from any WireTire PEM certificate.
func InspectCertPEM(certPEM []byte, now time.Time, warnWithin time.Duration) (CertStatus, error) {
	cert, err := ParseCertificatePEM(certPEM)
	if err != nil {
		return CertStatus{}, err
	}
	u, err := findWireTireURI(cert.URIs)
	if err != nil {
		return CertStatus{}, err
	}
	kind, netID, userID, deviceID, nodeID, err := parseIdentityURI(u)
	if err != nil {
		return CertStatus{}, err
	}
	pubFP, err := FingerprintPublicKey(cert.PublicKey)
	if err != nil {
		return CertStatus{}, err
	}
	remaining := cert.NotAfter.Sub(now)
	expired := now.After(cert.NotAfter) || now.Before(cert.NotBefore)
	expiringSoon := !expired && warnWithin > 0 && remaining <= warnWithin
	return CertStatus{
		Kind:                 kind,
		NetworkID:            netID,
		UserID:               userID,
		DeviceID:             deviceID,
		NodeID:               nodeID,
		PublicKeyFingerprint: pubFP,
		CertFingerprint:      FingerprintCert(cert),
		NotBefore:            cert.NotBefore,
		NotAfter:             cert.NotAfter,
		Remaining:            remaining,
		Expired:              expired,
		ExpiringSoon:         expiringSoon,
	}, nil
}

// ParseEndpoints extracts DNS names and IP addresses from endpoint strings ("host:port" or "host").
func ParseEndpoints(endpoints []string) (dnsNames []string, ips []net.IP) {
	seenDNS := map[string]struct{}{}
	seenIP := map[string]struct{}{}
	addHost := func(host string) {
		host = strings.TrimSpace(host)
		if host == "" {
			return
		}
		if ip := net.ParseIP(host); ip != nil {
			s := ip.String()
			if _, ok := seenIP[s]; !ok {
				seenIP[s] = struct{}{}
				ips = append(ips, ip)
			}
			return
		}
		if _, ok := seenDNS[host]; !ok {
			seenDNS[host] = struct{}{}
			dnsNames = append(dnsNames, host)
		}
	}
	for _, ep := range endpoints {
		if h, _, err := net.SplitHostPort(ep); err == nil {
			addHost(h)
		} else {
			addHost(ep)
		}
	}
	// Always include loopback for local management / lab verification.
	addHost("localhost")
	addHost("127.0.0.1")
	addHost("::1")
	return dnsNames, ips
}

func hasOU(cert *x509.Certificate, want string) bool {
	for _, ou := range cert.Subject.OrganizationalUnit {
		if ou == want {
			return true
		}
	}
	return false
}

func hasExtKeyUsage(cert *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, eku := range cert.ExtKeyUsage {
		if eku == want {
			return true
		}
	}
	return false
}
