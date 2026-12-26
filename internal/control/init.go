package control

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wiretire/internal/pki"
	"wiretire/internal/store"
)

var (
	ErrAlreadyInitialized = errors.New("server data directory is already initialized")
	ErrNotInitialized     = errors.New("server data directory is not initialized")
)

const DefaultBootstrapTTL = 15 * time.Minute

// NodeMeta stores immutable local node metadata persisted in <data-dir>/meta.json.
type NodeMeta struct {
	NetworkID        string    `json:"network_id"`
	NodeID           string    `json:"node_id"`
	Label            string    `json:"label"`
	Endpoints        []string  `json:"endpoints"`
	RaftAddr         string    `json:"raft_addr,omitempty"`
	BootstrapCluster bool      `json:"bootstrap_cluster,omitempty"`
	JoinPeer         string    `json:"join_peer,omitempty"`
	InitializedAt    time.Time `json:"initialized_at"`
}

// BootstrapState persists non-secret bootstrap verification metadata in <data-dir>/bootstrap.json.
// The raw bootstrap token is NEVER written to disk.
type BootstrapState struct {
	NetworkID               string    `json:"network_id"`
	NodeID                  string    `json:"node_id"`
	TokenHashSHA256         string    `json:"token_hash_sha256"`
	ServerCertFingerprint   string    `json:"server_cert_fingerprint"`
	ExpiresAt               time.Time `json:"expires_at"`
	Completed               bool      `json:"completed"`
	CompletedOwnerUserID    string    `json:"completed_owner_user_id,omitempty"`
	CompletedDeviceID       string    `json:"completed_device_id,omitempty"`
	CompletedDeviceKeyFP    string    `json:"completed_device_key_fp,omitempty"`
	CompletedTrustRootFP    string    `json:"completed_trust_root_fp,omitempty"`
	CompletedConfigRevision uint64    `json:"completed_config_revision,omitempty"`
	CompletedAt             time.Time `json:"completed_at,omitempty"`
}

type InitOptions struct {
	DataDir      string
	NetworkID    string
	NodeID       string
	Label        string
	Endpoints    []string
	RaftAddr     string
	BootstrapTTL time.Duration
	Now          func() time.Time
}

type InitResult struct {
	Meta            NodeMeta
	BootstrapBundle pki.BootstrapBundle
}

// InitServer initializes a clean server data directory, creating the node keypair,
// temporary bootstrap TLS certificate, and one-time bootstrap token hash.
// Refuses to touch an already initialized directory.
func InitServer(opts InitOptions) (*InitResult, error) {
	if opts.DataDir == "" {
		return nil, errors.New("data-dir is required")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	// Refuse if directory already contains any WireTire state or non-hidden files.
	if entries, err := os.ReadDir(opts.DataDir); err == nil {
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".") {
				return nil, fmt.Errorf("%w: %s is not empty (found %s)", ErrAlreadyInitialized, opts.DataDir, e.Name())
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect data-dir: %w", err)
	}

	if err := os.MkdirAll(opts.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data-dir: %w", err)
	}

	netID := strings.TrimSpace(opts.NetworkID)
	if netID == "" {
		var err error
		netID, err = pki.GenerateRandomID("net")
		if err != nil {
			return nil, err
		}
	}
	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" {
		h, _ := os.Hostname()
		nodeID = sanitizeID(h)
		if nodeID == "" {
			nodeID = "node-1"
		}
	}
	label := strings.TrimSpace(opts.Label)
	if label == "" {
		label = nodeID
	}
	endpoints := opts.Endpoints
	if len(endpoints) == 0 {
		endpoints = []string{"127.0.0.1:7443"}
	}
	ttl := opts.BootstrapTTL
	if ttl <= 0 {
		ttl = DefaultBootstrapTTL
	}

	_, nodePriv, err := pki.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	keyPEM, err := pki.MarshalPrivateKeyPEM(nodePriv)
	if err != nil {
		return nil, err
	}

	dnsNames, ips := pki.ParseEndpoints(endpoints)
	bootCertPEM, certFP, err := pki.GenerateBootstrapServerCert(nodePriv, netID, nodeID, dnsNames, ips, now, 24*time.Hour)
	if err != nil {
		return nil, err
	}

	rawToken, tokenHash, err := pki.GenerateToken()
	if err != nil {
		return nil, err
	}

	meta := NodeMeta{
		NetworkID:        netID,
		NodeID:           nodeID,
		Label:            label,
		Endpoints:        endpoints,
		RaftAddr:         strings.TrimSpace(opts.RaftAddr),
		BootstrapCluster: strings.TrimSpace(opts.RaftAddr) != "",
		InitializedAt:    now,
	}
	bootState := BootstrapState{
		NetworkID:             netID,
		NodeID:                nodeID,
		TokenHashSHA256:       tokenHash,
		ServerCertFingerprint: certFP,
		ExpiresAt:             now.Add(ttl),
		Completed:             false,
	}

	if err := writeFileAtomic(filepath.Join(opts.DataDir, "node.key"), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opts.DataDir, "bootstrap.crt"), bootCertPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(filepath.Join(opts.DataDir, "bootstrap.json"), bootState, 0o600); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(filepath.Join(opts.DataDir, "meta.json"), meta, 0o600); err != nil {
		return nil, err
	}

	// Initialize single-node state dir only when Raft is not configured.
	if meta.RaftAddr == "" {
		st, err := store.OpenSingleNodeStore(filepath.Join(opts.DataDir, "state"), netID)
		if err != nil {
			return nil, fmt.Errorf("init state store: %w", err)
		}
		if err := st.Close(); err != nil {
			return nil, err
		}
	}

	bundle := pki.BootstrapBundle{
		Version:           1,
		NetworkID:         netID,
		NodeID:            nodeID,
		Endpoint:          endpoints[0],
		ServerFingerprint: certFP,
		BootstrapToken:    rawToken,
		ExpiresAt:         bootState.ExpiresAt,
	}
	return &InitResult{
		Meta:            meta,
		BootstrapBundle: bundle,
	}, nil
}

func loadNodeDiskState(dataDir string) (NodeMeta, BootstrapState, ed25519.PrivateKey, []byte, []byte, []byte, error) {
	metaBytes, err := os.ReadFile(filepath.Join(dataDir, "meta.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, fmt.Errorf("%w: %s", ErrNotInitialized, dataDir)
		}
		return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, err
	}
	var meta NodeMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, fmt.Errorf("parse meta.json: %w", err)
	}

	var boot BootstrapState
	if bootBytes, err := os.ReadFile(filepath.Join(dataDir, "bootstrap.json")); err == nil {
		if err := json.Unmarshal(bootBytes, &boot); err != nil {
			return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, fmt.Errorf("parse bootstrap.json: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, fmt.Errorf("read bootstrap.json: %w", err)
	}

	keyPEM, err := os.ReadFile(filepath.Join(dataDir, "node.key"))
	if err != nil {
		return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, fmt.Errorf("read node.key: %w", err)
	}
	priv, err := pki.ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, err
	}

	bootCertPEM, err := os.ReadFile(filepath.Join(dataDir, "bootstrap.crt"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, fmt.Errorf("read bootstrap.crt: %w", err)
	}

	nodeCertPEM, err := os.ReadFile(filepath.Join(dataDir, "node.crt"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, fmt.Errorf("read node.crt: %w", err)
	}
	if len(bootCertPEM) == 0 && len(nodeCertPEM) == 0 {
		return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, errors.New("neither bootstrap.crt nor node.crt exists in data-dir")
	}

	localCAPEM, err := os.ReadFile(filepath.Join(dataDir, "ca.crt"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return NodeMeta{}, BootstrapState{}, nil, nil, nil, nil, fmt.Errorf("read ca.crt: %w", err)
	}

	return meta, boot, priv, bootCertPEM, nodeCertPEM, localCAPEM, nil
}

func writeJSONAtomic(path string, v any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomic(path, raw, mode)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func sanitizeID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func certMatchesKey(cert *x509.Certificate, priv ed25519.PrivateKey) bool {
	fp1, err := pki.FingerprintPublicKey(cert.PublicKey)
	if err != nil {
		return false
	}
	fp2, err := pki.FingerprintPublicKey(priv.Public())
	if err != nil {
		return false
	}
	return fp1 == fp2
}
