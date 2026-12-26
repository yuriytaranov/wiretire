package pki

import (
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
type InviteBundle struct {
	Version           int       `json:"v"`
	NetworkID         string    `json:"network_id"`
	InviteID          string    `json:"invite_id"`
	InviteToken       string    `json:"invite_token"`
	Kind              string    `json:"kind"` // "device" | "node"
	TargetUserID      string    `json:"target_user_id,omitempty"`
	Endpoint          string    `json:"endpoint"`
	ServerFingerprint string    `json:"server_fingerprint"`
	ExpiresAt         time.Time `json:"expires_at"`
}

func (b InviteBundle) EncodeManual() (string, error) {
	if b.Version == 0 {
		b.Version = 1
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
