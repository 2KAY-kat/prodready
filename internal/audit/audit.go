package audit

import (
	"context"
	"github.com/2KAY-kat/prodready/internal/project"
	"sort"
)

type Status string

const (
	Pass          Status = "pass"
	Fail          Status = "fail"
	Warn          Status = "warn"
	Review        Status = "review"
	NotApplicable Status = "not_applicable"
)

type Finding struct {
	RuleID      string
	Severity    string
	Title       string
	Description string
	File        string
	Line        int
	Remediation string
}
type RuleResult struct {
	ID       string
	Name     string
	Category string
	Status   Status
	Summary  string
	Findings []Finding
}
type Rule interface {
	ID() string
	Name() string
	Category() string
	Check(context.Context, *project.Project) RuleResult
}
type Summary struct {
	Passed        int
	Failed        int
	Warnings      int
	Reviews       int
	NotApplicable int
}
type Report struct {
	Root         string
	Stacks       []string
	FilesScanned int
	Results      []RuleResult
	Summary      Summary
}

func Run(ctx context.Context, p *project.Project, rules []Rule) Report {
	out := Report{Root: p.Root, Stacks: p.Stacks, FilesScanned: len(p.Files)}
	for _, r := range rules {
		v := r.Check(ctx, p)
		out.Results = append(out.Results, v)
		switch v.Status {
		case Pass:
			out.Summary.Passed++
		case Fail:
			out.Summary.Failed++
		case Warn:
			out.Summary.Warnings++
		case Review:
			out.Summary.Reviews++
		case NotApplicable:
			out.Summary.NotApplicable++
		}
	}
	sort.Slice(out.Results, func(i, j int) bool { return out.Results[i].ID < out.Results[j].ID })
	return out
}
