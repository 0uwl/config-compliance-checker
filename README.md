# C3: Config Compliance Checker

C3 checks Cisco IOS and Juniper Junos configs stored in git against a YAML policy. It runs in CI and writes reports that GitHub and GitLab show inline on pull and merge requests.

- A single static binary (Go) with no runtime dependencies. The Docker image is about 5 MB.
- Reads Cisco IOS and Junos configs, in both brace and `set` format, and detects the platform per file.
- Writes JSON, SARIF (GitHub code scanning), GitLab Code Quality and a Markdown summary.
- Uses RE2 regular expressions, which run in linear time, so a policy pattern can't hang a pipeline.

## Install

```bash
go install github.com/0uwl/config-compliance-checker/cmd/c3@latest
```

Binaries for Linux, macOS and Windows are attached to each [release](https://github.com/0uwl/config-compliance-checker/releases), or use the Docker image:

```bash
docker build -t c3 .
docker run --rm -v "$PWD:/work" c3 -policy policy.yml configs/
```

## Usage

```
c3 -policy policy.yml [flags] FILE|DIR...
```

Directories are searched recursively for `*.cfg` and `*.conf` files. Files named on the command line are always checked, whatever their extension.

| Flag | Default | Meaning |
|---|---|---|
| `-policy` | (required) | Policy YAML file |
| `-platform` | `auto` | `auto`, `ios` or `junos` |
| `-json FILE` | `-` (stdout) | JSON report |
| `-sarif FILE` | | SARIF 2.1.0 report for GitHub code scanning |
| `-codequality FILE` | | GitLab Code Quality report |
| `-markdown FILE` | | Markdown summary, e.g. `$GITHUB_STEP_SUMMARY` |

Platform detection: an unindented `set ` line or a line ending in `{` means Junos; anything else is IOS.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No violations |
| `1` | Warnings, no critical violations |
| `2` | At least one critical violation |
| `3` | Error: unreadable file or invalid policy |
| `64` | Bad usage |

### Scoring

Each device starts at 100. A critical violation costs 100, a warning 10 and an info 0, and the score never goes below 0.

## CI

### GitHub Actions

Copy [examples/github-c3.yml](examples/github-c3.yml) to `.github/workflows/c3.yml` in the repo that stores your configs, then set `policy` and `paths`. The core of it:

```yaml
- uses: 0uwl/config-compliance-checker@main
  with:
    policy: policy.yml
    paths: configs/
    fail-on: critical      # warning (default), critical or never
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: c3.sarif
```

Violations appear as annotations on the changed lines of the pull request, and a summary table appears on the run page.

The action is defined by [action.yml](action.yml) at the root of this repo; it builds C3 from source at the version you reference.

### GitLab CI

```yaml
include:
  - remote: https://raw.githubusercontent.com/0uwl/config-compliance-checker/main/examples/gitlab-c3.yml

variables:
  C3_POLICY: policy.yml
  C3_PATHS: configs/
```

Violations appear in the merge request's Code Quality widget and diff. To let warnings pass, add `allow_failure: {exit_codes: [1]}` to the `c3` job.

### Checking only changed files

C3 checks the paths it is given. To check only the configs a change touches:

```bash
git diff --name-only --diff-filter=d origin/main... -- '*.cfg' '*.conf' | xargs -r c3 -policy policy.yml
```

## Policy file format

```yaml
include:              # optional: other policy files, relative to this one
  - base.yml

policies:
  required:           # or: forbidden
    <policy_name>:
      platform: ios   # optional: ios or junos; without it the policy applies to both
      scope: global | interfaces | vty | <regex>
      rules:
        <rule_name>:
          severity: info | warning | critical   # default: warning
          conditions:   # optional: which blocks in the scope the rule applies to
            all: [{pattern: ..., not_pattern: ...}]
            any: [{pattern: ..., not_pattern: ...}]
          match:        # the compliance check itself
            all: [{pattern: ..., not_pattern: ...}]
            any: [{pattern: ..., not_pattern: ...}]
          message: <text>
          example: |
            <compliant config>
```

- **required**: a violation when `match` does not hold. **forbidden**: a violation when it does.
- **all / any**: every `all` item and at least one `any` item must hold. An item holds when its `pattern` matches some line and its `not_pattern` matches none.
- Patterns are matched against lines **with leading whitespace removed**, so `'^shutdown$'` matches an indented interface line. Put regexes in single quotes in YAML so backslashes survive.
- Rules from included files come first. Redefining the same `policy/rule` replaces it, so a file can override the severity or message of a rule it includes. Circular includes are an error.
- Patterns are validated when the policy loads. A bad regex, severity or platform stops the run with exit code 3.

See [examples/policy.yml](examples/policy.yml) for a commented IOS example.

### Scopes

| Scope | IOS | Junos |
|---|---|---|
| `global` | every top-level line | every `set` line |
| `interfaces` | `^interface ` | `^set interfaces \S+` |
| `vty` | `^line vty` | (none) |
| `<regex>` | each line matching it, with the deeper-indented lines below it as its contents | `set` lines grouped by the text the regex matched, with the rest of each line as its contents |

A scope regex without a leading `^` gets one added.

### Junos

Brace-format configs are converted to `set` form before checking, so you write one policy for both formats:

```yaml
policies:
  forbidden:
    services:
      platform: junos
      scope: global
      rules:
        no-telnet:
          severity: critical
          match:
            all:
              - pattern: '^set system services telnet$'
  required:
    interfaces:
      platform: junos
      scope: interfaces            # blocks like "set interfaces ge-0/0/0"
      rules:
        client-bpdu:
          conditions:
            all:
              - pattern: '^description .*Client'
          match:
            all:
              - pattern: '^bpdu-guard$'
```

### Where violations point

A `forbidden` violation points at the line that matched. A `required` violation points at the scope's block: the `interface`/`line vty` line on IOS, the first line of the group on Junos, or the hostname line for `global`.

## Reports

The JSON report is an array with one object per file:

```json
[
  {
    "device": "router1",
    "file": "configs/router1.cfg",
    "platform": "ios",
    "score": 0,
    "status": "critical",
    "violations": [
      {
        "rule": "no-telnet",
        "policy": "vty",
        "severity": "critical",
        "message": "Telnet must not be used. Use SSH instead",
        "example": "line vty 0 15\n transport input ssh",
        "scope": "line vty 0 15",
        "line": 6
      }
    ]
  }
]
```

## Development

```bash
go test ./...            # run the tests
go test ./... -update    # rewrite golden report files after an intended change
go build -o c3 ./cmd/c3
```
