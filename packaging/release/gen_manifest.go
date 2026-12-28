package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"wiretire/internal/buildinfo"
	"wiretire/internal/updater"
)

type artifactSpec struct {
	key      string
	relPath  string
	required bool
}

func main() {
	var (
		versionFlag = flag.String("version", "", "release version (defaults to WIRETIRE_VERSION or ./VERSION)")
		repoURLFlag = flag.String("repo-url", "", "GitHub repository URL (defaults to WIRETIRE_REPO_URL or git remote origin)")
		notesFlag   = flag.String("notes", "", "optional release notes summary")
		distDir     = flag.String("dist-dir", "dist", "distribution artifacts root directory")
		outJSON     = flag.String("out-json", filepath.Join("docs", "release.json"), "output path for GitHub Pages release.json")
		allowPart   = flag.Bool("allow-partial", false, "allow generating manifest when only a subset of platform packages is present")
	)
	flag.Parse()

	ver := strings.TrimSpace(*versionFlag)
	if ver == "" {
		ver = strings.TrimSpace(os.Getenv("WIRETIRE_VERSION"))
	}
	if ver == "" {
		raw, err := os.ReadFile("VERSION")
		if err != nil {
			fatalf("read VERSION: %v", err)
		}
		ver = strings.TrimSpace(string(raw))
	}
	parsedVer, err := buildinfo.ParseSemVer(ver)
	if err != nil {
		fatalf("invalid release version %q: %v", ver, err)
	}
	ver = parsedVer.String()
	tag := "v" + ver

	repoURL := strings.TrimRight(strings.TrimSpace(*repoURLFlag), "/")
	if repoURL == "" {
		repoURL = strings.TrimRight(strings.TrimSpace(os.Getenv("WIRETIRE_REPO_URL")), "/")
	}
	if repoURL == "" {
		repoURL = detectGitHubRepoURL()
	}
	if repoURL == "" {
		fatalf("could not determine GitHub repository URL; set WIRETIRE_REPO_URL=https://github.com/<owner>/<repo>")
	}

	notes := strings.TrimSpace(*notesFlag)
	if notes == "" {
		notes = strings.TrimSpace(os.Getenv("WIRETIRE_RELEASE_NOTES"))
	}

	specs := []artifactSpec{
		{key: "android", relPath: filepath.Join("android", fmt.Sprintf("wiretire-android-%s.apk", ver)), required: true},
		{key: "macos-arm64", relPath: filepath.Join("macos", fmt.Sprintf("wiretire-macos-%s-arm64.pkg", ver)), required: true},
		{key: "windows-amd64", relPath: filepath.Join("windows", fmt.Sprintf("wiretire-windows-%s-amd64.msi", ver)), required: true},
		{key: "linux-client-amd64", relPath: filepath.Join("linux", fmt.Sprintf("wiretire-client_%s_amd64.deb", ver)), required: true},
		{key: "linux-client-arm64", relPath: filepath.Join("linux", fmt.Sprintf("wiretire-client_%s_arm64.deb", ver)), required: true},
		{key: "linux-server-amd64", relPath: filepath.Join("linux", fmt.Sprintf("wiretire-server_%s_amd64.deb", ver)), required: true},
		{key: "linux-server-arm64", relPath: filepath.Join("linux", fmt.Sprintf("wiretire-server_%s_arm64.deb", ver)), required: true},
	}

	dlBase := fmt.Sprintf("%s/releases/download/%s", repoURL, tag)
	pkgs := make(map[string]updater.PackageAsset)
	var sumLines []string

	for _, sp := range specs {
		full := filepath.Join(*distDir, sp.relPath)
		hash, size, err := hashFile(full)
		if err != nil {
			if os.IsNotExist(err) && *allowPart {
				continue
			}
			fatalf("missing or unreadable release artifact %s: %v", full, err)
		}
		fname := filepath.Base(full)
		asset := updater.PackageAsset{
			Version:  ver,
			Filename: fname,
			URL:      dlBase + "/" + fname,
			SHA256:   hash,
			Size:     size,
		}

		// Attach optional macOS .dmg companion if built alongside .pkg.
		if sp.key == "macos-arm64" {
			dmgPath := filepath.Join(*distDir, "macos", fmt.Sprintf("wiretire-macos-%s-arm64.dmg", ver))
			if dmgHash, dmgSize, derr := hashFile(dmgPath); derr == nil {
				dmgName := filepath.Base(dmgPath)
				asset.DMG = &updater.PackageAsset{
					Version:  ver,
					Filename: dmgName,
					URL:      dlBase + "/" + dmgName,
					SHA256:   dmgHash,
					Size:     dmgSize,
				}
				sumLines = append(sumLines, fmt.Sprintf("%s  %s", hash, fname))
				sumLines = append(sumLines, fmt.Sprintf("%s  %s", dmgHash, dmgName))
				pkgs[sp.key] = asset
				continue
			}
		}

		sumLines = append(sumLines, fmt.Sprintf("%s  %s", hash, fname))
		pkgs[sp.key] = asset
	}

	if len(pkgs) == 0 {
		fatalf("no release artifacts found in %s for version %s", *distDir, ver)
	}

	mf := updater.Manifest{
		SchemaVersion:  updater.CurrentManifestSchema,
		Version:        ver,
		Tag:            tag,
		PublishedAt:    time.Now().UTC().Format(time.RFC3339),
		ReleasePageURL: fmt.Sprintf("%s/releases/tag/%s", repoURL, tag),
		Notes:          notes,
		Packages:       pkgs,
	}

	rawJSON, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		fatalf("marshal release.json: %v", err)
	}
	rawJSON = append(rawJSON, '\n')

	// Self-validate generated manifest with the exact client parser before writing.
	if _, err := updater.ParseAndValidateManifest(rawJSON, false); err != nil {
		fatalf("generated release.json failed validation: %v", err)
	}

	if err := os.MkdirAll(filepath.Dir(*outJSON), 0o755); err != nil {
		fatalf("mkdir %s: %v", filepath.Dir(*outJSON), err)
	}
	if err := os.WriteFile(*outJSON, rawJSON, 0o644); err != nil {
		fatalf("write %s: %v", *outJSON, err)
	}

	sumsPath := filepath.Join(*distDir, "SHA256SUMS.txt")
	sumsContent := strings.Join(sumLines, "\n") + "\n"
	if err := os.WriteFile(sumsPath, []byte(sumsContent), 0o644); err != nil {
		fatalf("write %s: %v", sumsPath, err)
	}

	fmt.Printf("Generated %s (%d packages, version %s)\n", *outJSON, len(pkgs), tag)
	fmt.Printf("Generated %s:\n%s", sumsPath, sumsContent)
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), st.Size(), nil
}

func detectGitHubRepoURL() string {
	out, err := exec.Command("git", "remote", "get-url", "origin").Output()
	if err != nil {
		return ""
	}
	raw := strings.TrimSpace(string(out))
	raw = strings.TrimSuffix(raw, ".git")
	if strings.HasPrefix(raw, "git@github.com:") {
		slug := strings.TrimPrefix(raw, "git@github.com:")
		return "https://github.com/" + slug
	}
	if strings.HasPrefix(raw, "https://github.com/") {
		return raw
	}
	return ""
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "gen_manifest: "+format+"\n", args...)
	os.Exit(1)
}
