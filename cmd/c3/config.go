package main

import (
	"regexp"
	"strings"
)

// Line is one config statement. Text has leading whitespace removed, so
// policy patterns never need to care about indentation.
type Line struct {
	Text   string
	No     int // 1-based line number in the original file
	Indent int // IOS only; always 0 for Junos set lines
}

type Config struct {
	Platform string // "ios" or "junos"
	Lines    []Line
}

// Block is one object a rule is evaluated against: an interface, a vty
// line, or the whole config for the global scope.
type Block struct {
	Text  string // shown as "scope" in reports
	No    int
	Lines []Line // what conditions and match patterns are run against
}

// DetectPlatform: an unindented "set " statement or a "{"-terminated line
// means Junos. (Indented "set" is an IOS route-map clause.)
func DetectPlatform(src string) string {
	for _, l := range strings.Split(src, "\n") {
		if strings.HasPrefix(l, "set ") || strings.HasSuffix(strings.TrimSpace(l), "{") {
			return "junos"
		}
	}
	return "ios"
}

func Parse(src, platform string) Config {
	if platform == "junos" {
		return Config{"junos", parseJunos(src)}
	}
	return Config{"ios", parseIOS(src)}
}

// ponytail: banner bodies are parsed as ordinary lines; strip them if a policy ever trips on banner text.
func parseIOS(src string) []Line {
	var out []Line
	for i, raw := range strings.Split(src, "\n") {
		raw = strings.TrimRight(raw, " \t\r")
		t := strings.TrimLeft(raw, " \t")
		if t == "" || strings.HasPrefix(t, "!") {
			continue
		}
		out = append(out, Line{t, i + 1, len(raw) - len(t)})
	}
	return out
}

// parseJunos returns flat "set ..." statements. Files already in set form
// are kept as is; curly-brace files are converted with a path stack.
func parseJunos(src string) []Line {
	var out []Line
	var path []string
	inComment := false
	for i, raw := range strings.Split(src, "\n") {
		t := strings.TrimSpace(raw)
		if inComment {
			if strings.Contains(t, "*/") {
				inComment = false
			}
			continue
		}
		if strings.HasPrefix(t, "/*") {
			inComment = !strings.Contains(t, "*/")
			continue
		}
		if j := strings.Index(t, " ## "); j >= 0 { // trailing annotation, e.g. "## SECRET-DATA"
			t = strings.TrimSpace(t[:j])
		}
		switch {
		case t == "" || strings.HasPrefix(t, "#"):
		case strings.HasPrefix(t, "set "):
			out = append(out, Line{Text: t, No: i + 1})
		case strings.HasSuffix(t, "{"):
			path = append(path, strings.TrimSpace(strings.TrimSuffix(t, "{")))
		case t == "}":
			if len(path) > 0 {
				path = path[:len(path)-1]
			}
		case strings.HasSuffix(t, ";"):
			for _, stmt := range expandList(strings.TrimSuffix(t, ";")) {
				out = append(out, Line{Text: strings.Join(append([]string{"set"}, append(path, stmt)...), " "), No: i + 1})
			}
		}
	}
	return out
}

// expandList turns "members [ a b ]" into "members a", "members b",
// which is how Junos prints lists in set form.
func expandList(stmt string) []string {
	open, end := strings.Index(stmt, "["), strings.LastIndex(stmt, "]")
	if open < 0 || end < open {
		return []string{stmt}
	}
	prefix := strings.TrimSpace(stmt[:open])
	var out []string
	for _, item := range strings.Fields(stmt[open+1 : end]) {
		out = append(out, prefix+" "+item)
	}
	return out
}

var hostnameRe = regexp.MustCompile(`^(hostname |set system host-name )`)

// Blocks returns the objects a scope selects.
//
//   - global: one block holding every top-level line.
//   - IOS: each line whose text matches the scope; its lines are the
//     deeper-indented lines that follow it.
//   - Junos: set lines grouped by the text the scope matched; each block's
//     lines are the rest of the statement after that match.
func (c Config) Blocks(scope *regexp.Regexp) []Block {
	if scope == nil {
		b := Block{Text: "global", No: 1}
		for _, l := range c.Lines {
			if l.Indent == 0 {
				b.Lines = append(b.Lines, l)
				if hostnameRe.MatchString(l.Text) && b.Text == "global" {
					b.Text, b.No = l.Text, l.No
				}
			}
		}
		return []Block{b}
	}
	var out []Block
	if c.Platform == "junos" {
		idx := map[string]int{}
		for _, l := range c.Lines {
			m := scope.FindStringIndex(l.Text)
			if m == nil {
				continue
			}
			key := l.Text[:m[1]]
			i, ok := idx[key]
			if !ok {
				i = len(out)
				idx[key] = i
				out = append(out, Block{Text: key, No: l.No})
			}
			if rest := strings.TrimSpace(l.Text[m[1]:]); rest != "" {
				out[i].Lines = append(out[i].Lines, Line{Text: rest, No: l.No})
			}
		}
		return out
	}
	for i, l := range c.Lines {
		if !scope.MatchString(l.Text) {
			continue
		}
		b := Block{Text: l.Text, No: l.No}
		for _, child := range c.Lines[i+1:] {
			if child.Indent <= l.Indent {
				break
			}
			b.Lines = append(b.Lines, child)
		}
		out = append(out, b)
	}
	return out
}
