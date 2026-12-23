package rules

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/2KAY-kat/prodready/internal/project"
)

func TestCredentialFindingDoesNotExposeMatchedValue(t *testing.T) {
	root := t.TempDir()
	secret := "pass" + "word = " + string(rune(34)) + "fixture-only-value-123" + string(rune(34))
	if err := os.WriteFile(filepath.Join(root, "settings.go"), []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := project.Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := credentials(context.Background(), p)
	if len(got.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(got.Findings))
	}
	if strings.Contains(got.Findings[0].Description, "fixture-only-value") {
		t.Fatal("finding leaked matched value")
	}
}

func TestRealEnvFileIsExcluded(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("TOKEN=secret"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := project.Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.Files[".env"]; ok {
		t.Fatal(".env should not be scanned")
	}
}
