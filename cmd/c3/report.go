package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

func writeJSON(w io.Writer, reports []Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(reports)
}

func fingerprint(r Report, v Violation) string {
	sum := sha256.Sum256([]byte(r.File + "\x00" + v.Policy + "\x00" + v.Rule + "\x00" + v.Scope))
	return fmt.Sprintf("%x", sum[:16])
}

func describe(v Violation) string {
	msg := v.Message
	if msg == "" {
		msg = v.Rule
	}
	if v.Scope != "" && v.Scope != "global" {
		msg += " (" + v.Scope + ")"
	}
	return msg
}

// writeSARIF emits SARIF 2.1.0, which GitHub code scanning turns into
// inline annotations on the pull request.
func writeSARIF(w io.Writer, reports []Report) error {
	type obj = map[string]any
	level := map[string]string{"critical": "error", "warning": "warning", "info": "note"}

	ruleIdx := map[string]int{}
	rules := []obj{}
	results := []obj{}
	for _, r := range reports {
		for _, v := range r.Violations {
			id := v.Policy + "/" + v.Rule
			if _, ok := ruleIdx[id]; !ok {
				ruleIdx[id] = len(rules)
				rule := obj{"id": id, "shortDescription": obj{"text": describeRule(v)}}
				if v.Example != "" {
					rule["help"] = obj{"text": v.Example, "markdown": "Example:\n\n```\n" + v.Example + "\n```"}
				}
				rules = append(rules, rule)
			}
			results = append(results, obj{
				"ruleId":    id,
				"ruleIndex": ruleIdx[id],
				"level":     level[v.Severity],
				"message":   obj{"text": describe(v)},
				"locations": []obj{{"physicalLocation": obj{
					"artifactLocation": obj{"uri": r.File},
					"region":           obj{"startLine": max(v.Line, 1)},
				}}},
				"partialFingerprints": obj{"c3/v1": fingerprint(r, v)},
			})
		}
	}
	return json.NewEncoder(w).Encode(obj{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []obj{{
			"tool":    obj{"driver": obj{"name": "c3", "informationUri": "https://github.com/0uwl/config-compliance-checker", "rules": rules}},
			"results": results,
		}},
	})
}

func describeRule(v Violation) string {
	if v.Message != "" {
		return v.Message
	}
	return v.Rule
}

// writeCodeQuality emits the GitLab Code Quality format shown in merge
// request widgets and diffs.
func writeCodeQuality(w io.Writer, reports []Report) error {
	type issue struct {
		Description string `json:"description"`
		CheckName   string `json:"check_name"`
		Fingerprint string `json:"fingerprint"`
		Severity    string `json:"severity"`
		Location    struct {
			Path  string `json:"path"`
			Lines struct {
				Begin int `json:"begin"`
			} `json:"lines"`
		} `json:"location"`
	}
	sev := map[string]string{"critical": "critical", "warning": "major", "info": "info"}
	issues := []issue{}
	for _, r := range reports {
		for _, v := range r.Violations {
			i := issue{Description: describe(v), CheckName: v.Policy + "/" + v.Rule, Fingerprint: fingerprint(r, v), Severity: sev[v.Severity]}
			i.Location.Path = r.File
			i.Location.Lines.Begin = max(v.Line, 1)
			issues = append(issues, i)
		}
	}
	return json.NewEncoder(w).Encode(issues)
}

func writeMarkdown(w io.Writer, reports []Report) error {
	icon := map[string]string{"ok": "✅", "warning": "⚠️", "critical": "❌", "info": "ℹ️"}
	var b strings.Builder
	b.WriteString("## C3 compliance report\n\n")
	if len(reports) == 0 {
		b.WriteString("No config files checked.\n")
	} else {
		b.WriteString("| Device | Status | Score | Violations |\n|---|---|---|---|\n")
		for _, r := range reports {
			fmt.Fprintf(&b, "| `%s` | %s %s | %d | %d |\n", r.File, icon[r.Status], r.Status, r.Score, len(r.Violations))
		}
	}
	for _, r := range reports {
		if len(r.Violations) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n<details><summary><code>%s</code>: %d violation(s)</summary>\n\n", r.File, len(r.Violations))
		for _, v := range r.Violations {
			fmt.Fprintf(&b, "- %s **%s** line %d: %s\n", icon[v.Severity], v.Rule, max(v.Line, 1), strings.ReplaceAll(describe(v), "\n", " "))
		}
		b.WriteString("\n</details>\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
