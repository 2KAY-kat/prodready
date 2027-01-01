package project

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeFile(t *testing.T, root, name, body string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScanDetectsNestedManifests(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "backend/api/composer.json", "{}")
	writeFile(t, root, "frontend/store/package.json", "{}")
	writeFile(t, root, "services/worker/go.mod", "module example")
	writeFile(t, root, "infra/Dockerfile", "FROM scratch")

	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Go", "PHP", "JavaScript/TypeScript", "Docker"}
	if !reflect.DeepEqual(got.Stacks, want) {
		t.Fatalf("Stacks = %#v, want %#v", got.Stacks, want)
	}
}

func TestDetectStacksDeduplicatesAndKeepsStableOrder(t *testing.T) {
	files := map[string][]byte{
		"apps/one/package.json":  []byte("{}"),
		"apps/two/package.json":  []byte("{}"),
		"services/api/pyproject.toml": []byte(""),
		"mobile/Cargo.toml":      []byte(""),
		"gradle/build.gradle.kts": []byte(""),
	}
	got := detectStacks(files)
	want := []string{"JavaScript/TypeScript", "Python", "Rust", "JVM"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("detectStacks() = %#v, want %#v", got, want)
	}
}

func TestScanDoesNotDetectIgnoredDirectories(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "node_modules/example/package.json", "{}")
	writeFile(t, root, "vendor/example/composer.json", "{}")
	writeFile(t, root, "app/main.go", "package main")

	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Go"}
	if !reflect.DeepEqual(got.Stacks, want) {
		t.Fatalf("Stacks = %#v, want %#v", got.Stacks, want)
	}
}
