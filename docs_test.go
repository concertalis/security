package security_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readDoc(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestDocumentationDescribesTrialRelease(t *testing.T) {
	t.Parallel()

	readme := readDoc(t, "README.md")
	for _, want := range []string{
		"Status: v0.2.0",
		"## Install",
		"## Modules",
		"## What works today",
		"## What it does not do",
		"## Verify",
		"github.com/concertalis/security/password",
		"github.com/concertalis/security/jwt",
		"github.com/concertalis/security/httpguard",
		"docs/guide.md",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md does not contain %q", want)
		}
	}
	for _, stale := range []string{"No code yet", "Status: design"} {
		if strings.Contains(readme, stale) {
			t.Errorf("README.md still contains stale text %q", stale)
		}
	}

	guide := readDoc(t, filepath.Join("docs", "guide.md"))
	for _, want := range []string{
		"adr/0001-public-contract.md",
		"Principal",
		"Sessions",
		"password",
		"jwt",
		"Voter",
		"CSRF",
		"RateLimit",
		"httpguard",
		"conformance",
		"descriptor",
	} {
		if !strings.Contains(guide, want) {
			t.Errorf("docs/guide.md does not contain %q", want)
		}
	}

	index := readDoc(t, filepath.Join("docs", "index.md"))
	if !strings.Contains(index, "guide.md") {
		t.Error("docs/index.md does not link the guide")
	}
	for _, stale := range []string{"No code yet", "Status: design"} {
		if strings.Contains(index, stale) {
			t.Errorf("docs/index.md still contains stale text %q", stale)
		}
	}

	nav := readDoc(t, "zensical.toml")
	if !strings.Contains(nav, `"Guide" = "guide.md"`) {
		t.Error("zensical.toml does not list the guide page in navigation")
	}

	changelog := readDoc(t, "CHANGELOG.md")
	_, release, found := strings.Cut(changelog, "## [0.1.0]")
	if !found {
		t.Fatal("CHANGELOG.md has no 0.1.0 section")
	}
	for _, want := range []string{"ADR 0001", "session", "password", "jwt", "httpguard", "conformance", "descriptor"} {
		if !strings.Contains(strings.ToLower(release), strings.ToLower(want)) {
			t.Errorf("CHANGELOG.md 0.1.0 section does not mention %q", want)
		}
	}

	llms := readDoc(t, filepath.Join("docs", "llms.txt"))
	for _, stale := range []string{"command-line application", "scaffold placeholder", "go run ./cmd/security"} {
		if strings.Contains(llms, stale) {
			t.Errorf("docs/llms.txt still contains stale scaffold text %q", stale)
		}
	}
}

func TestPublicDocsDoNotLinkPrivateDocumentationRepository(t *testing.T) {
	t.Parallel()

	paths := []string{
		"README.md",
		"AGENTS.md",
		"SCAFFOLDING.md",
		"CHANGELOG.md",
		"SECURITY.md",
		"zensical.toml",
		filepath.Join("docs", "index.md"),
		filepath.Join("docs", "guide.md"),
		filepath.Join("docs", "glossary.md"),
		filepath.Join("docs", "llms.txt"),
		filepath.Join("docs", "adr", "0001-public-contract.md"),
	}
	linkPattern := regexp.MustCompile(`(?i)\]\([^)]*documentation`)
	for _, path := range paths {
		body := readDoc(t, path)
		for _, forbidden := range []string{
			"github.com/concertalis/documentation",
			"../documentation",
		} {
			if strings.Contains(body, forbidden) {
				t.Errorf("%s contains a private documentation reference %q", path, forbidden)
			}
		}
		if linkPattern.MatchString(body) {
			t.Errorf("%s contains a Markdown link to the private documentation repository", path)
		}
	}
}
