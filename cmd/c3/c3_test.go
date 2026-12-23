package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/golden")

const testPolicy = "testdata/policies/test_policy.yml"

func checkFile(t *testing.T, cfgPath, policyPath string) Report {
	t.Helper()
	rules, err := LoadPolicy(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return check(cfgPath, Parse(string(src), DetectPlatform(string(src))), rules)
}

func ruleNames(r Report) string {
	var names []string
	for _, v := range r.Violations {
		names = append(names, v.Rule)
	}
	return strings.Join(names, " ")
}

// Expected results were recorded from the original Python C3 on the same fixtures.
func TestIOSFixturesMatchPythonC3(t *testing.T) {
	cases := []struct {
		cfg    string
		score  int
		status string
		rules  string
	}{
		{"access_desc_compliant.cfg", 0, "critical", "aaa-model password-encryption unused_vlan"},
		{"clean.cfg", 100, "ok", ""},
		{"client_access_compliant.cfg", 0, "critical", "aaa-model password-encryption unused_vlan"},
		{"client_no_sticky.cfg", 0, "critical", "aaa-model password-encryption unused_vlan"},
		{"client_ports.cfg", 70, "warning", "aaa-model client_access exec-timeout"},
		{"compliant.cfg", 80, "warning", "client_access exec-timeout"},
		{"overloaded.cfg", 0, "critical", "aaa-model password-encryption unused_vlan exec-timeout no-http-server no-telnet"},
		{"protected_compliant.cfg", 0, "critical", "aaa-model password-encryption unused_vlan"},
		{"protected_violation.cfg", 0, "critical", "aaa-model password-encryption unused_vlan protected_port"},
		{"telnet.cfg", 0, "critical", "aaa-model unused_vlan exec-timeout no-telnet"},
		{"unused_skipped.cfg", 0, "critical", "aaa-model password-encryption unused_vlan"},
		{"unused_violation.cfg", 0, "critical", "aaa-model password-encryption unused_vlan unused_port"},
		{"warnings_only.cfg", 70, "warning", "aaa-model unused_vlan exec-timeout"},
	}
	for _, c := range cases {
		r := checkFile(t, "testdata/configs/"+c.cfg, testPolicy)
		if r.Score != c.score || r.Status != c.status || ruleNames(r) != c.rules {
			t.Errorf("%s: got %d %s [%s], want %d %s [%s]", c.cfg, r.Score, r.Status, ruleNames(r), c.score, c.status, c.rules)
		}
	}
}

func TestInterfaceRules(t *testing.T) {
	cases := map[string]string{
		"client_access_compliant.cfg": "",
		"client_ports.cfg":            "client_access",
		"client_no_sticky.cfg":        "", // not_pattern in conditions skips it
		"access_desc_compliant.cfg":   "", // second "any" condition
		"protected_compliant.cfg":     "",
		"protected_violation.cfg":     "protected_port",
		"unused_violation.cfg":        "unused_port",
		"unused_skipped.cfg":          "",
		"telnet.cfg":                  "",
	}
	for cfg, want := range cases {
		if got := ruleNames(checkFile(t, "testdata/configs/"+cfg, "testdata/policies/interface_policy.yml")); got != want {
			t.Errorf("%s: got [%s], want [%s]", cfg, got, want)
		}
	}
}

func TestViolationLines(t *testing.T) {
	r := checkFile(t, "testdata/configs/overloaded.cfg", testPolicy)
	lines := map[string]int{}
	for _, v := range r.Violations {
		lines[v.Rule] = v.Line
	}
	// forbidden → the offending line; required → the scope's parent line.
	want := map[string]int{"no-http-server": 3, "no-telnet": 6, "exec-timeout": 5, "aaa-model": 1}
	for rule, line := range want {
		if lines[rule] != line {
			t.Errorf("%s: line %d, want %d", rule, lines[rule], line)
		}
	}
}

func TestJunosBraceAndSetFormsAgree(t *testing.T) {
	read := func(p string) []string {
		src, _ := os.ReadFile(p)
		var out []string
		for _, l := range Parse(string(src), DetectPlatform(string(src))).Lines {
			out = append(out, l.Text)
		}
		return out
	}
	brace, set := read("testdata/configs/srx1.conf"), read("testdata/configs/srx1-set.conf")
	if strings.Join(brace, "\n") != strings.Join(set, "\n") {
		t.Errorf("brace form:\n%s\n\nset form:\n%s", strings.Join(brace, "\n"), strings.Join(set, "\n"))
	}
}

func TestJunosPolicy(t *testing.T) {
	for _, cfg := range []string{"srx1.conf", "srx1-set.conf"} {
		r := checkFile(t, "testdata/configs/"+cfg, "testdata/policies/junos.yml")
		if r.Platform != "junos" || ruleNames(r) != "ntp client-bpdu no-telnet" || r.Status != "critical" {
			t.Errorf("%s: got %s %s [%s]", cfg, r.Platform, r.Status, ruleNames(r))
		}
		if r.Violations[1].Scope != "set interfaces ge-0/0/0" {
			t.Errorf("%s: client-bpdu scope %q", cfg, r.Violations[1].Scope)
		}
	}
	// The telnet line is 10 in the brace file and 5 in the set file.
	for cfg, line := range map[string]int{"srx1.conf": 10, "srx1-set.conf": 5} {
		if v := checkFile(t, "testdata/configs/"+cfg, "testdata/policies/junos.yml").Violations[2]; v.Line != line {
			t.Errorf("%s: no-telnet line %d, want %d", cfg, v.Line, line)
		}
	}
}

func TestDetectPlatform(t *testing.T) {
	ios := "route-map RM permit 10\n set local-preference 200\n"
	if DetectPlatform(ios) != "ios" {
		t.Error("indented IOS route-map set detected as junos")
	}
}

func TestPolicyIncludes(t *testing.T) {
	rules, err := LoadPolicy("testdata/policies/child.yml")
	if err != nil || len(rules) != 2 || rules[0].Name != "aaa-model" || rules[1].Name != "no-http-server" {
		t.Fatalf("child.yml: %v %v", rules, err)
	}
	rules, err = LoadPolicy("testdata/policies/override_child.yml")
	if err != nil || len(rules) != 1 || rules[0].Severity != "critical" || !strings.Contains(rules[0].Message, "critical in this environment") {
		t.Fatalf("override_child.yml: %v %v", rules, err)
	}
	if _, err := LoadPolicy("testdata/policies/circular_a.yml"); err == nil || !strings.Contains(err.Error(), "circular include") {
		t.Fatalf("circular include: %v", err)
	}
}

func TestPolicyValidation(t *testing.T) {
	bad := map[string]string{
		"severity": "policies:\n  required:\n    p:\n      scope: global\n      rules:\n        r:\n          severity: fatal\n",
		"regex":    "policies:\n  required:\n    p:\n      scope: global\n      rules:\n        r:\n          match:\n            all:\n              - pattern: '('\n",
		"type":     "policies:\n  mandatory:\n    p:\n      scope: global\n",
	}
	for name, y := range bad {
		p := filepath.Join(t.TempDir(), "p.yml")
		os.WriteFile(p, []byte(y), 0o644)
		if _, err := LoadPolicy(p); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestExitCodes(t *testing.T) {
	cases := map[string]int{"clean.cfg": 0, "warnings_only.cfg": 1, "telnet.cfg": 2}
	for cfg, want := range cases {
		if got := run([]string{"-policy", testPolicy, "testdata/configs/" + cfg}, &bytes.Buffer{}, &bytes.Buffer{}); got != want {
			t.Errorf("%s: exit %d, want %d", cfg, got, want)
		}
	}
	if got := run([]string{"testdata/configs/clean.cfg"}, &bytes.Buffer{}, &bytes.Buffer{}); got != 64 {
		t.Errorf("missing -policy: exit %d, want 64", got)
	}
	// A directory gives the worst status of the files in it.
	if got := run([]string{"-policy", testPolicy, "testdata/configs"}, &bytes.Buffer{}, &bytes.Buffer{}); got != 2 {
		t.Errorf("directory: exit %d, want 2", got)
	}
}

func TestReportsGolden(t *testing.T) {
	dir := t.TempDir()
	args := []string{"-policy", "testdata/policies/test_policy.yml", "-json", filepath.Join(dir, "report.json")}
	for _, f := range []string{"sarif", "codequality", "markdown"} {
		args = append(args, "-"+f, filepath.Join(dir, "report."+f))
	}
	run(append(args, "testdata/configs/telnet.cfg", "testdata/configs/clean.cfg"), &bytes.Buffer{}, &bytes.Buffer{})

	for _, f := range []string{"json", "sarif", "codequality", "markdown"} {
		got, _ := os.ReadFile(filepath.Join(dir, "report."+f))
		golden := "testdata/golden/report." + f
		if *update {
			os.MkdirAll("testdata/golden", 0o755)
			os.WriteFile(golden, got, 0o644)
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%v (run go test -update)", err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from %s (run go test -update if intended):\n%s", f, golden, got)
		}
	}
}
