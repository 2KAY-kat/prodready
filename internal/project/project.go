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

var ignored = map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true, "coverage": true, ".next": true, ".venv": true, "venv": true, "target": true}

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
	found := map[string]bool{}
	for name := range p.Files {
		switch {
		case name == "go.mod":
			found["Go"] = true
		case name == "composer.json":
			found["PHP"] = true
		case name == "package.json":
			found["JavaScript/TypeScript"] = true
		case name == "requirements.txt" || name == "pyproject.toml":
			found["Python"] = true
		case name == "Cargo.toml":
			found["Rust"] = true
		case name == "pom.xml" || name == "build.gradle" || name == "build.gradle.kts":
			found["JVM"] = true
		case name == "Gemfile":
			found["Ruby"] = true
		}
		if filepath.Base(name) == "Dockerfile" {
			found["Docker"] = true
		}
	}
	for _, stack := range []string{"Go", "PHP", "JavaScript/TypeScript", "Python", "Rust", "JVM", "Ruby", "Docker"} {
		if found[stack] {
			p.Stacks = append(p.Stacks, stack)
		}
	}
	return p, nil
}
