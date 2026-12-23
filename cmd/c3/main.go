// Command c3 checks Cisco IOS and Juniper Junos configs against a YAML
// policy and writes reports for CI (JSON, SARIF, GitLab Code Quality,
// Markdown).
package main

import (
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type Report struct {
	Device     string      `json:"device"`
	File       string      `json:"file"`
	Platform   string      `json:"platform"`
	Score      int         `json:"score"`
	Status     string      `json:"status"`
	Violations []Violation `json:"violations"`
}

var configExts = map[string]bool{".cfg": true, ".conf": true}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("c3", flag.ContinueOnError)
	fl.SetOutput(stderr)
	policy := fl.String("policy", "", "policy YAML file (required)")
	platform := fl.String("platform", "auto", "auto, ios or junos")
	outs := map[string]*string{
		"json":        fl.String("json", "-", "write the JSON report to `file` (- for stdout)"),
		"sarif":       fl.String("sarif", "", "write a SARIF report to `file` (GitHub code scanning)"),
		"codequality": fl.String("codequality", "", "write a GitLab Code Quality report to `file`"),
		"markdown":    fl.String("markdown", "", "write a Markdown summary to `file` (e.g. $GITHUB_STEP_SUMMARY)"),
	}
	fl.Usage = func() {
		fmt.Fprintln(stderr, "usage: c3 -policy policy.yml [flags] FILE|DIR...\n\nDirectories are searched recursively for *.cfg and *.conf files.\nExit status: 0 ok, 1 warnings, 2 critical, 3 error, 64 usage.\n\nflags:")
		fl.PrintDefaults()
	}
	if err := fl.Parse(args); err != nil {
		return 64
	}
	if *policy == "" || fl.NArg() == 0 || (*platform != "auto" && *platform != "ios" && *platform != "junos") {
		fl.Usage()
		return 64
	}

	rules, err := LoadPolicy(*policy)
	if err != nil {
		fmt.Fprintln(stderr, "c3:", err)
		return 3
	}
	files, err := collect(fl.Args())
	if err != nil {
		fmt.Fprintln(stderr, "c3:", err)
		return 3
	}

	reports := []Report{}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(stderr, "c3:", err)
			return 3
		}
		p := *platform
		if p == "auto" {
			p = DetectPlatform(string(src))
		}
		reports = append(reports, check(f, Parse(string(src), p), rules))
	}

	writers := map[string]func(io.Writer, []Report) error{
		"json": writeJSON, "sarif": writeSARIF, "codequality": writeCodeQuality, "markdown": writeMarkdown,
	}
	for name, path := range outs {
		if *path == "" {
			continue
		}
		if err := writeTo(*path, stdout, reports, writers[name]); err != nil {
			fmt.Fprintln(stderr, "c3:", err)
			return 3
		}
	}

	exit := 0
	for _, r := range reports {
		exit = max(exit, map[string]int{"ok": 0, "warning": 1, "critical": 2}[r.Status])
	}
	return exit
}

// collect expands directories; files named explicitly are always checked.
func collect(args []string) ([]string, error) {
	var files []string
	for _, a := range args {
		info, err := os.Stat(a)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, a)
			continue
		}
		err = filepath.WalkDir(a, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && configExts[filepath.Ext(p)] {
				files = append(files, p)
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return files, nil
}

func check(path string, cfg Config, rules []*Rule) Report {
	r := Report{
		Device:     strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)),
		File:       filepath.ToSlash(filepath.Clean(path)),
		Platform:   cfg.Platform,
		Score:      100,
		Status:     "ok",
		Violations: []Violation{},
	}
	for _, rule := range rules {
		r.Violations = append(r.Violations, rule.Evaluate(cfg)...)
	}
	for _, v := range r.Violations {
		r.Score -= weights[v.Severity]
		if v.Severity == "critical" {
			r.Status = "critical"
		} else if v.Severity == "warning" && r.Status == "ok" {
			r.Status = "warning"
		}
	}
	r.Score = max(r.Score, 0)
	return r
}

func writeTo(path string, stdout io.Writer, reports []Report, w func(io.Writer, []Report) error) error {
	if path == "-" {
		return w(stdout, reports)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := w(f, reports); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
