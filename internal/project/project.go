package project

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type Project struct {
	Root   string
	Files  map[string][]byte
	Stacks []string
}

var ignored = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, "coverage": true, ".next": true, ".venv": true,
	"venv": true, "target": true,
}

func Scan(root string) (*Project, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, os.ErrInvalid
	}

	p := &Project{Root: abs, Files: map[string][]byte{}}
	err = filepath.WalkDir(abs, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != abs && ignored[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}

		rel, err := filepath.Rel(abs, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		base := filepath.Base(rel)
		if strings.HasPrefix(base, ".env") && base != ".env.example" {
			return nil
		}

		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() > 1<<20 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.IndexByte(string(data), 0) >= 0 {
			return nil
		}
		p.Files[rel] = data
		return nil
	})
	if err != nil {
		return nil, err
	}

	p.Stacks = detectStacks(p.Files)
	return p, nil
}

// detectStacks identifies technologies from manifest filenames at any depth.
// Paths are intentionally retained in Project.Files; stack names are unique.
func detectStacks(files map[string][]byte) []string {
	found := map[string]bool{}
	for path := range files {
		switch filepath.Base(path) {
		case "go.mod":
			found["Go"] = true
		case "composer.json":
			found["PHP"] = true
		case "package.json":
			found["JavaScript/TypeScript"] = true
		case "requirements.txt", "pyproject.toml":
			found["Python"] = true
		case "Cargo.toml":
			found["Rust"] = true
		case "pom.xml", "build.gradle", "build.gradle.kts":
			found["JVM"] = true
		case "Gemfile":
			found["Ruby"] = true
		case "Dockerfile":
			found["Docker"] = true
		}
	}

	var stacks []string
	for _, stack := range []string{
		"Go", "PHP", "JavaScript/TypeScript", "Python",
		"Rust", "JVM", "Ruby", "Docker",
	} {
		if found[stack] {
			stacks = append(stacks, stack)
		}
	}
	return stacks
}
