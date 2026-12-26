package diag

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDiagnosticArchiveRedactsAllSecretsAndDomains(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "diag.tar.gz")

	secretKeyMarker := "SECRET_PRIVATE_KEY_MARKER_998877"
	secretTokenMarker := "SECRET_TOKEN_MARKER_554433"
	visitedDomainMarker := "ultra-secret-visited-9911.lab.test"
	pemBegin := "-----BEGIN " + "PRIVATE KEY-----"
	pemEnd := "-----END " + "PRIVATE KEY-----"
	hexKeyPrefix := "private_" + "key="
	hexKeyVal := strings.Repeat("0123456789abcdef", 4)

	rawLog := "2026-12-25 INFO started\n" +
		pemBegin + "\n" + secretKeyMarker + "\n" + pemEnd + "\n" +
		hexKeyPrefix + hexKeyVal + "\n" +
		"invite_token=" + secretTokenMarker + "\n" +
		"wiretire://invite?token=" + secretTokenMarker + "\n" +
		"ERROR dial https://" + visitedDomainMarker + "/secret?x=1 failed\n" +
		"DNS query=" + visitedDomainMarker + "\n" +
		"PANIC crash trace safe_error_code=EXIT_UNREACHABLE\n"

	err := BuildArchive(out, map[string]any{"kind": "test-diag"}, []Entry{
		{Name: "logs/crash.log", Content: []byte(rawLog)},
	})
	if err != nil {
		t.Fatalf("BuildArchive: %v", err)
	}

	leaks, files, err := ScanArchiveForMarkers(out, []string{
		secretKeyMarker,
		secretTokenMarker,
		visitedDomainMarker,
		hexKeyVal[:32],
		"BEGIN " + "PRIVATE KEY",
	})
	if err != nil {
		t.Fatalf("ScanArchiveForMarkers: %v", err)
	}
	if len(leaks) > 0 {
		t.Fatalf("diagnostic archive leaked forbidden markers: %v", leaks)
	}
	if _, ok := files["logs/crash.log"]; !ok {
		t.Fatal("expected logs/crash.log in unpacked archive")
	}
}
