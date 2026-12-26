package pki

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

const (
	recoveryDomainSeparator = "wiretire-owner-recovery-v1"
	MaxRecoveryWindow       = 15 * time.Minute
)

// RecoveryStatement is a short-lived, single-use owner access recovery authorization
// signed offline by the network's root administrative CA private key.
type RecoveryStatement struct {
	Domain             string   `json:"domain"`
	NetworkID          string   `json:"network_id"`
	RequestID          string   `json:"request_id"`
	OwnerUserID        string   `json:"owner_user_id"`
	NewDeviceID        string   `json:"new_device_id"`
	NewDevicePubKeyFP  string   `json:"new_device_pubkey_fp"`
	IssuedAtUnixNs     int64    `json:"issued_at_unix_ns"`
	ExpiresAtUnixNs    int64    `json:"expires_at_unix_ns"`
	RevokeDeviceIDs    []string `json:"revoke_device_ids,omitempty"`
}

func (s RecoveryStatement) canonicalBytes() ([]byte, error) {
	cp := s
	cp.Domain = recoveryDomainSeparator
	if len(cp.RevokeDeviceIDs) > 0 {
		cp.RevokeDeviceIDs = append([]string(nil), cp.RevokeDeviceIDs...)
		sort.Strings(cp.RevokeDeviceIDs)
	}
	return json.Marshal(cp)
}

// SignRecoveryStatement signs stmt using the local administrative CA private key.
func SignRecoveryStatement(ca *CA, stmt RecoveryStatement) ([]byte, error) {
	if ca == nil || len(ca.Key) == 0 {
		return nil, errors.New("valid CA with private key is required")
	}
	if stmt.NetworkID != ca.NetworkID {
		return nil, fmt.Errorf("statement network_id %q != CA network_id %q", stmt.NetworkID, ca.NetworkID)
	}
	raw, err := stmt.canonicalBytes()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(ca.Key, raw), nil
}

// VerifyRecoveryStatement verifies a CA-signed owner recovery statement against trustRootsPEM and current time.
func VerifyRecoveryStatement(trustRootsPEM []string, expectedNetworkID string, stmt RecoveryStatement, sig []byte, now time.Time) error {
	if len(trustRootsPEM) == 0 {
		return errors.New("no trust roots configured")
	}
	if stmt.NetworkID != expectedNetworkID {
		return fmt.Errorf("recovery network_id %q != expected %q", stmt.NetworkID, expectedNetworkID)
	}
	if stmt.RequestID == "" || stmt.OwnerUserID == "" || stmt.NewDeviceID == "" || stmt.NewDevicePubKeyFP == "" {
		return errors.New("recovery statement missing required fields")
	}
	issuedAt := time.Unix(0, stmt.IssuedAtUnixNs).UTC()
	expiresAt := time.Unix(0, stmt.ExpiresAtUnixNs).UTC()
	if !expiresAt.After(issuedAt) {
		return errors.New("recovery expires_at must be after issued_at")
	}
	if expiresAt.Sub(issuedAt) > MaxRecoveryWindow {
		return fmt.Errorf("recovery validity window exceeds max %s", MaxRecoveryWindow)
	}
	if now.After(expiresAt) {
		return errors.New("recovery statement has expired")
	}
	if now.Add(2 * time.Minute).Before(issuedAt) {
		return errors.New("recovery statement issued_at is too far in the future")
	}

	raw, err := stmt.canonicalBytes()
	if err != nil {
		return err
	}

	for _, rootPEM := range trustRootsPEM {
		caCert, err := VerifyTrustRoot([]byte(rootPEM), expectedNetworkID, now)
		if err != nil {
			continue
		}
		edPub, ok := caCert.PublicKey.(ed25519.PublicKey)
		if !ok {
			continue
		}
		if ed25519.Verify(edPub, raw, sig) {
			return nil
		}
	}
	return errors.New("recovery statement CA signature verification failed")
}
