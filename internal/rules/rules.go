package rules

import (
	"bufio"
	"bytes"
	"context"
	"github.com/2KAY-kat/prodready/internal/audit"
	"github.com/2KAY-kat/prodready/internal/project"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type rule struct {
	id, name, category string
	fn                 func(context.Context, *project.Project) audit.RuleResult
}

func (r rule) ID() string                                                   { return r.id }
func (r rule) Name() string                                                 { return r.name }
func (r rule) Category() string                                             { return r.category }
func (r rule) Check(c context.Context, p *project.Project) audit.RuleResult { return r.fn(c, p) }
func result(id, name, cat string) audit.RuleResult {
	return audit.RuleResult{ID: id, Name: name, Category: cat, Status: audit.Pass, Summary: "No issue detected by this check."}
}
func item(id, severity, title, desc, file string, line int, fix string) audit.Finding {
	return audit.Finding{RuleID: id, Severity: severity, Title: title, Description: desc, File: file, Line: line, Remediation: fix}
}
func attach(r audit.RuleResult, f []audit.Finding) audit.RuleResult {
	if len(f) > 0 {
		r.Status = audit.Fail
		r.Summary = "Potential issue detected. Review the evidence before release."
		r.Findings = f
	}
	return r
}

func Registry() []audit.Rule {
	return []audit.Rule{
		rule{"SEC-001", "Hard-coded credential indicators", "Security", credentials},
		rule{"SEC-002", "TLS verification disabled", "Security", tlsDisabled},
		rule{"CFG-001", "Environment file ignore rule", "Configuration", envIgnore},
		rule{"DEP-001", "Dependency lockfile presence", "Dependencies", lockfiles},
		rule{"TEST-001", "Automated test files present", "Testing", tests},
		rule{"REL-001", "Container user configured", "Reliability", containerUser},
		rule{"DOC-001", "Project README present", "Documentation", readme},
	}
}
func scan(ctx context.Context, p *project.Project, patterns []*regexp.Regexp, id, title, desc, fix string) []audit.Finding {
	var out []audit.Finding
	for name, data := range p.Files {
		if ctx.Err() != nil {
			return out
		}
		if strings.HasPrefix(filepath.Base(name), ".env") {
			continue
		}
		s := bufio.NewScanner(bytes.NewReader(data))
		s.Buffer(make([]byte, 4096), 1<<20)
		line := 0
		for s.Scan() {
			line++
			for _, re := range patterns {
				if re.Match(s.Bytes()) {
					out = append(out, item(id, "high", title, desc, name, line, fix))
					break
				}
			}
		}
	}
	return out
}
func credentials(c context.Context, p *project.Project) audit.RuleResult {
	r := result("SEC-001", "Hard-coded credential indicators", "Security")
	patterns := []*regexp.Regexp{regexp.MustCompile("-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), regexp.MustCompile("\\bAKIA[0-9A-Z]{16}\\b"), regexp.MustCompile("(?i)\\b(password|passwd|secret|api[_-]?key|access[_-]?token)\\b\\s*[:=]\\s*[\"'][^\"'\\s]{8,}[\"']")}
	return attach(r, scan(c, p, patterns, r.ID, "Possible hard-coded credential", "A source line matches a credential-like pattern. The matched value is never displayed.", "Move credentials to a secret manager or environment configuration, rotate exposed credentials, and review repository history."))
}
func tlsDisabled(c context.Context, p *project.Project) audit.RuleResult {
	r := result("SEC-002", "TLS verification disabled", "Security")
	patterns := []*regexp.Regexp{regexp.MustCompile("InsecureSkipVerify\\s*:\\s*true"), regexp.MustCompile("(?i)verify\\s*=\\s*False"), regexp.MustCompile("NODE_TLS_REJECT_UNAUTHORIZED\\s*[:=]\\s*[\"']?0")}
	return attach(r, scan(c, p, patterns, r.ID, "TLS verification may be disabled", "A code or configuration pattern appears to disable certificate verification.", "Restore certificate verification and configure a trusted CA bundle."))
}
func envIgnore(_ context.Context, p *project.Project) audit.RuleResult {
	r := result("CFG-001", "Environment file ignore rule", "Configuration")
	example := false
	for n := range p.Files {
		if filepath.Base(n) == ".env.example" {
			example = true
		}
	}
	if !example {
		r.Status = audit.NotApplicable
		r.Summary = "No .env.example detected; applicability could not be established."
		return r
	}
	if !regexp.MustCompile("(?m)^\\s*\\.env(?:\\s|$|/|\\*)").Match(p.Files[".gitignore"]) {
		r.Status = audit.Warn
		r.Summary = "No clear .env ignore entry was detected."
		r.Findings = []audit.Finding{item(r.ID, "medium", "Verify environment files are ignored", "An .env.example exists but .gitignore does not clearly exclude real environment files.", ".gitignore", 0, "Ignore .env and .env.* while explicitly allowing .env.example. Check whether any real environment files are already tracked.")}
	}
	return r
}
func lockfiles(_ context.Context, p *project.Project) audit.RuleResult {
	r := result("DEP-001", "Dependency lockfile presence", "Dependencies")
	var missing []string
	for manifest := range p.Files {
		dir := filepath.ToSlash(filepath.Dir(manifest))
		base := filepath.Base(manifest)
		has := func(names ...string) bool {
			for _, name := range names {
				candidate := name
				if dir != "." { candidate = dir + "/" + name }
				if _, ok := p.Files[candidate]; ok { return true }
			}
			return false
		}
		switch base {
		case "package.json":
			if !has("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml") {
				missing = append(missing, manifest+" (package lockfile)")
			}
		case "composer.json":
			if !has("composer.lock") { missing = append(missing, manifest+" (composer.lock)") }
		case "Cargo.toml":
			if !has("Cargo.lock") { missing = append(missing, manifest+" (Cargo.lock)") }
		case "pyproject.toml":
			if !has("poetry.lock", "uv.lock", "pdm.lock") { missing = append(missing, manifest+" (Python lockfile)") }
		case "Pipfile":
			if !has("Pipfile.lock") { missing = append(missing, manifest+" (Pipfile.lock)") }
		case "go.mod":
			if hasGoRequirements(p.Files[manifest]) && !has("go.sum") {
				missing = append(missing, manifest+" (go.sum)")
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		r.Status = audit.Warn
		r.Summary = "Lockfile not detected for: " + strings.Join(missing, ", ")
		r.Findings = []audit.Finding{item(r.ID, "medium", "Dependency lockfile missing", r.Summary, "", 0, "Commit the appropriate package-manager lockfile beside each dependency manifest when required for reproducible dependency resolution.")}
	}
	return r
}

func hasGoRequirements(data []byte) bool {
	inRequireBlock := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") { continue }
		if strings.HasPrefix(line, "require (") {
			inRequireBlock = true
			continue
		}
		if inRequireBlock {
			if line == ")" { inRequireBlock = false; continue }
			fields := strings.Fields(line)
			if len(fields) >= 2 { return true }
			continue
		}
		if strings.HasPrefix(line, "require ") && len(strings.Fields(line)) >= 3 { return true }
	}
	return false
}

func tests(_ context.Context, p *project.Project) audit.RuleResult {
	r := result("TEST-001", "Automated test files present", "Testing")
	for n := range p.Files {
		b := filepath.Base(n)
		if strings.HasSuffix(b, "_test.go") || strings.Contains(b, ".test.") || strings.Contains(b, ".spec.") || strings.HasPrefix(n, "tests/") || strings.HasPrefix(n, "test/") {
			return r
		}
	}
	r.Status = audit.Warn
	r.Summary = "No common automated test naming pattern was detected; tests may use another convention."
	r.Findings = []audit.Finding{item(r.ID, "medium", "No test files detected", r.Summary, "", 0, "Add automated tests for critical business logic, authentication, authorization, data access, and failure paths.")}
	return r
}
func containerUser(_ context.Context, p *project.Project) audit.RuleResult {
	r := result("REL-001", "Container user configured", "Reliability")
	found := false
	for n, data := range p.Files {
		if filepath.Base(n) == "Dockerfile" {
			found = true
			if !regexp.MustCompile("(?mi)^\\s*USER\\s+\\S+").Match(data) {
				r.Status = audit.Review
				r.Summary = "A Dockerfile has no USER instruction; inspect whether the image runs as root."
				r.Findings = append(r.Findings, item(r.ID, "medium", "Container runtime user not explicit", "No USER instruction was found.", n, 0, "Configure a dedicated non-root runtime user where compatible with the image."))
			}
		}
	}
	if !found {
		r.Status = audit.NotApplicable
		r.Summary = "No Dockerfile detected."
	}
	return r
}
func readme(_ context.Context, p *project.Project) audit.RuleResult {
	r := result("DOC-001", "Project README present", "Documentation")
	for _, n := range []string{"README.md", "README", "readme.md"} {
		if _, ok := p.Files[n]; ok {
			return r
		}
	}
	r.Status = audit.Warn
	r.Summary = "No root-level README detected."
	r.Findings = []audit.Finding{item(r.ID, "low", "Project README missing", r.Summary, "", 0, "Document setup, configuration, testing, build, deployment, and operational procedures.")}
	return r
}
