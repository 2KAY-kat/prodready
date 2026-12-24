package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/2KAY-kat/prodready/internal/audit"
	"github.com/2KAY-kat/prodready/internal/project"
	"github.com/2KAY-kat/prodready/internal/rules"
	"io"
	"strings"
)

func Run(args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		usage(out)
		return 0
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(out, "prodready 0.1.0-dev")
		return 0
	case "audit":
		return auditCommand(args[1:], out, errOut)
	case "inspect":
		return inspectCommand(args[1:], out, errOut)
	case "rules":
		if len(args) == 2 && args[1] == "list" {
			for _, r := range rules.Registry() {
				fmt.Fprintf(out, "%-8s %-16s %s\n", r.ID(), r.Category(), r.Name())
			}
			return 0
		}
		fmt.Fprintln(errOut, "usage: prodready rules list")
		return 2
	default:
		fmt.Fprintf(errOut, "unknown command %q\n", args[0])
		usage(errOut)
		return 2
	}
}
func usage(w io.Writer) {
	fmt.Fprintln(w, "ProdReady - local-first production-readiness auditor\n\nUsage:\n  prodready audit [path] [--format text|json]\n  prodready inspect [path]\n  prodready rules list\n  prodready version\n\nAudits are read-only. Project scripts are not executed and repository contents are not uploaded.")
}
func parse(args []string) (string, string, error) {
	root, format := ".", "text"
	hasPath := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--format":
			if i+1 >= len(args) {
				return "", "", fmt.Errorf("--format requires text or json")
			}
			i++
			format = args[i]
		case strings.HasPrefix(a, "--format="):
			format = strings.TrimPrefix(a, "--format=")
		case strings.HasPrefix(a, "-"):
			return "", "", fmt.Errorf("unknown option %s", a)
		default:
			if hasPath {
				return "", "", fmt.Errorf("only one project path may be supplied")
			}
			root = a
			hasPath = true
		}
	}
	if format != "text" && format != "json" {
		return "", "", fmt.Errorf("unsupported format %q", format)
	}
	return root, format, nil
}
func auditCommand(args []string, out, errOut io.Writer) int {
	root, format, err := parse(args)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	p, err := project.Scan(root)
	if err != nil {
		fmt.Fprintf(errOut, "scan failed: %v\n", err)
		return 2
	}
	report := audit.Run(context.Background(), p, rules.Registry())
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(out, "ProdReady | Production Readiness Audit\nProject: %s\nFiles: %d scanned\n", report.Root, report.FilesScanned)
	if len(report.Stacks) == 0 {
		fmt.Fprintln(out, "Stacks: none detected")
	} else {
		fmt.Fprintf(out, "Stacks: %s\n", strings.Join(report.Stacks, ", "))
	}
	for _, r := range report.Results {
		fmt.Fprintf(out, "\n[%s] %s - %s\n  %s\n", strings.ToUpper(string(r.Status)), r.ID, r.Name, r.Summary)
		for _, f := range r.Findings {
			if f.File != "" {
				fmt.Fprintf(out, "  Location: %s", f.File)
				if f.Line > 0 {
					fmt.Fprintf(out, ":%d", f.Line)
				}
				fmt.Fprintln(out)
			}
			fmt.Fprintf(out, "  Fix: %s\n", f.Remediation)
		}
	}
	s := report.Summary
	fmt.Fprintf(out, "\nSummary: %d passed | %d failed | %d warnings | %d reviews | %d not applicable\n", s.Passed, s.Failed, s.Warnings, s.Reviews, s.NotApplicable)
	fmt.Fprintln(out, "Heuristic checks only. A clean report is not proof that a system is secure or production-ready.")
	if s.Failed > 0 {
		return 1
	}
	return 0
}
func inspectCommand(args []string, out, errOut io.Writer) int {
	if len(args) > 1 {
		fmt.Fprintln(errOut, "usage: prodready inspect [path]")
		return 2
	}
	root := "."
	if len(args) == 1 {
		root = args[0]
	}
	p, err := project.Scan(root)
	if err != nil {
		fmt.Fprintf(errOut, "scan failed: %v\n", err)
		return 2
	}
	fmt.Fprintf(out, "Project: %s\nFiles: %d\nStacks: %s\n", p.Root, len(p.Files), strings.Join(p.Stacks, ", "))
	return 0
}
