package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type Cond struct {
	Pattern    string `yaml:"pattern"`
	NotPattern string `yaml:"not_pattern"`
	pat, not   *regexp.Regexp
}

type CondBlock struct {
	All []Cond `yaml:"all"`
	Any []Cond `yaml:"any"`
}

type Rule struct {
	Type       string // required | forbidden
	Policy     string
	Name       string
	Platform   string // "" means every platform
	scope      *regexp.Regexp
	Severity   string    `yaml:"severity"`
	Conditions CondBlock `yaml:"conditions"`
	Match      CondBlock `yaml:"match"`
	Message    string    `yaml:"message"`
	Example    string    `yaml:"example"`
}

var weights = map[string]int{"critical": 100, "warning": 10, "info": 0}

// scopeAliases keeps the short scope names from the original C3 policies.
var scopeAliases = map[string]map[string]*regexp.Regexp{
	"ios":   {"interfaces": regexp.MustCompile(`^interface `), "vty": regexp.MustCompile(`^line vty`)},
	"junos": {"interfaces": regexp.MustCompile(`^set interfaces \S+`)},
}

// LoadPolicy reads a policy file and its includes. Included rules come
// first; a later definition of the same policy/rule replaces the earlier
// one in place.
func LoadPolicy(path string) ([]*Rule, error) {
	rules, err := loadFile(path, nil)
	if err != nil {
		return nil, err
	}
	var out []*Rule
	pos := map[string]int{}
	for _, r := range rules {
		key := r.Policy + "\x00" + r.Name
		if i, ok := pos[key]; ok {
			out[i] = r
			continue
		}
		pos[key] = len(out)
		out = append(out, r)
	}
	return out, nil
}

func loadFile(path string, stack []string) ([]*Rule, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	for _, s := range stack {
		if s == abs {
			return nil, fmt.Errorf("circular include: %s", abs)
		}
	}
	stack = append(stack, abs)

	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Include  []string  `yaml:"include"`
		Policies yaml.Node `yaml:"policies"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	var rules []*Rule
	for _, inc := range doc.Include {
		r, err := loadFile(filepath.Join(filepath.Dir(abs), inc), stack)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r...)
	}

	// Policies and rules are YAML maps; walk the nodes to keep file order.
	for _, typ := range pairs(&doc.Policies) {
		if typ.key != "required" && typ.key != "forbidden" {
			return nil, fmt.Errorf("%s: policies.%s: must be required or forbidden", path, typ.key)
		}
		for _, pol := range pairs(typ.val) {
			var p struct {
				Scope    string    `yaml:"scope"`
				Platform string    `yaml:"platform"`
				Rules    yaml.Node `yaml:"rules"`
			}
			if err := pol.val.Decode(&p); err != nil {
				return nil, fmt.Errorf("%s: policy %s: %w", path, pol.key, err)
			}
			for _, rn := range pairs(&p.Rules) {
				r := &Rule{Type: typ.key, Policy: pol.key, Name: rn.key, Platform: p.Platform, Severity: "warning"}
				where := fmt.Sprintf("%s: rule %s/%s", path, pol.key, rn.key)
				if err := rn.val.Decode(r); err != nil {
					return nil, fmt.Errorf("%s: %w", where, err)
				}
				if err := r.compile(p.Scope); err != nil {
					return nil, fmt.Errorf("%s: %w", where, err)
				}
				rules = append(rules, r)
			}
		}
	}
	return rules, nil
}

type pair struct {
	key string
	val *yaml.Node
}

func pairs(n *yaml.Node) []pair {
	var out []pair
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			out = append(out, pair{n.Content[i].Value, n.Content[i+1]})
		}
	}
	return out
}

func (r *Rule) compile(scope string) error {
	if _, ok := weights[r.Severity]; !ok {
		return fmt.Errorf("severity %q: must be info, warning or critical", r.Severity)
	}
	if r.Platform != "" && r.Platform != "ios" && r.Platform != "junos" {
		return fmt.Errorf("platform %q: must be ios or junos", r.Platform)
	}
	r.Message = strings.TrimSpace(r.Message)
	r.Example = strings.TrimRight(r.Example, "\n")

	if scope == "" {
		return fmt.Errorf("policy has no scope")
	}
	if scope != "global" {
		// An alias is only known once the platform is; resolve it per file in scopeFor.
		if !strings.HasPrefix(scope, "^") {
			scope = "^" + scope
		}
		re, err := regexp.Compile(scope)
		if err != nil {
			return fmt.Errorf("scope: %w", err)
		}
		r.scope = re
	}
	for _, b := range []*CondBlock{&r.Conditions, &r.Match} {
		for _, list := range [][]Cond{b.All, b.Any} {
			for i := range list {
				c := &list[i]
				var err error
				if c.Pattern != "" {
					if c.pat, err = regexp.Compile(c.Pattern); err != nil {
						return err
					}
				}
				if c.NotPattern != "" {
					if c.not, err = regexp.Compile(c.NotPattern); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// scopeFor returns the scope regex for a platform: aliases like
// "interfaces" mean different things on IOS and Junos. nil means global.
func (r *Rule) scopeFor(platform string) *regexp.Regexp {
	if r.scope == nil {
		return nil
	}
	if a, ok := scopeAliases[platform][strings.TrimPrefix(r.scope.String(), "^")]; ok {
		return a
	}
	return r.scope
}

type Violation struct {
	Rule     string `json:"rule"`
	Policy   string `json:"policy"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Example  string `json:"example"`
	Scope    string `json:"scope"`
	Line     int    `json:"line"`
}

// find returns the line number of the first line in b matching re, or 0.
func find(b Block, re *regexp.Regexp) int {
	for _, l := range b.Lines {
		if re.MatchString(l.Text) {
			return l.No
		}
	}
	return 0
}

// holds reports whether one condition holds for b, and the line a
// positive pattern matched on (0 for not_pattern or no pattern).
func (c Cond) holds(b Block) (bool, int) {
	line := 0
	if c.pat != nil {
		if line = find(b, c.pat); line == 0 {
			return false, 0
		}
	}
	if c.not != nil && find(b, c.not) != 0 {
		return false, 0
	}
	return true, line
}

// test applies all/any semantics: every "all" item and at least one "any"
// item must hold. An empty block always holds.
func (cb CondBlock) test(b Block) (bool, int) {
	evidence := 0
	for _, c := range cb.All {
		ok, line := c.holds(b)
		if !ok {
			return false, 0
		}
		if evidence == 0 {
			evidence = line
		}
	}
	if len(cb.Any) == 0 {
		return true, evidence
	}
	for _, c := range cb.Any {
		if ok, line := c.holds(b); ok {
			if evidence == 0 {
				evidence = line
			}
			return true, evidence
		}
	}
	return false, 0
}

func (r *Rule) Evaluate(cfg Config) []Violation {
	if r.Platform != "" && r.Platform != cfg.Platform {
		return nil
	}
	if len(r.Match.All)+len(r.Match.Any) == 0 {
		return nil // nothing to check
	}
	var out []Violation
	for _, b := range cfg.Blocks(r.scopeFor(cfg.Platform)) {
		if ok, _ := r.Conditions.test(b); !ok {
			continue
		}
		matched, evidence := r.Match.test(b)
		line := b.No // required: point at the block that lacks the config
		if r.Type == "forbidden" {
			if !matched {
				continue
			}
			if evidence != 0 {
				line = evidence // forbidden: point at the offending line
			}
		} else if matched {
			continue
		}
		out = append(out, Violation{r.Name, r.Policy, r.Severity, r.Message, r.Example, b.Text, line})
	}
	return out
}
