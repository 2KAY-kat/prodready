package rules

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/2KAY-kat/prodready/internal/project"
	"github.com/2KAY-kat/prodready/internal/audit"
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


func TestLockfilesAreMatchedWithinEachPackage(t *testing.T) {
	p := &project.Project{Files: map[string][]byte{
		"package-lock.json": []byte("{}"),
		"frontend/package.json": []byte("{}"),
		"backend/composer.json": []byte("{}"),
		"backend/composer.lock": []byte("{}"),
		"worker/go.mod": []byte("module example\n"),
	}}
	got := lockfiles(context.Background(), p)
	if got.Status != audit.Warn {
		t.Fatalf("status = %q, want warn", got.Status)
	}
	if !strings.Contains(got.Summary, "frontend/package.json") {
		t.Fatalf("expected nested frontend package to be reported, got %q", got.Summary)
	}
	if strings.Contains(got.Summary, "backend/composer.json") {
		t.Fatalf("composer lockfile in same package should satisfy check: %q", got.Summary)
	}
	if strings.Contains(got.Summary, "worker/go.mod") {
		t.Fatalf("stdlib-only Go module should not require go.sum: %q", got.Summary)
	}
}

func TestLockfilesAcceptAlternativeNodeLockfiles(t *testing.T) {
	p := &project.Project{Files: map[string][]byte{
		"apps/web/package.json": []byte("{}"),
		"apps/web/pnpm-lock.yaml": []byte("lockfileVersion: 9"),
		"apps/api/go.mod": []byte("module example\nrequire example.com/lib v1.2.3\n"),
	}}
	got := lockfiles(context.Background(), p)
	if got.Status != audit.Warn {
		t.Fatalf("status = %q, want warn for Go module missing go.sum", got.Status)
	}
	if strings.Contains(got.Summary, "apps/web/package.json") {
		t.Fatalf("pnpm lockfile should satisfy Node package: %q", got.Summary)
	}
	if !strings.Contains(got.Summary, "apps/api/go.mod") {
		t.Fatalf("expected Go module without go.sum to be reported: %q", got.Summary)
	}
}

func TestHasGoRequirements(t *testing.T) {
	cases := []struct {
		name string
		mod  string
		want bool
	}{
		{name: "stdlib only", mod: "module example\n", want: false},
		{name: "single require", mod: "module example\nrequire example.com/lib v1.0.0\n", want: true},
		{name: "require block", mod: "module example\nrequire (\n example.com/lib v1.0.0\n)\n", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasGoRequirements([]byte(tc.mod)); got != tc.want {
				t.Fatalf("hasGoRequirements() = %v, want %v", got, tc.want)
			}
		})
	}
}
