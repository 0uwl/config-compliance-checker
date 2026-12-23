# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```
go test ./...                       # all tests
go test ./cmd/c3 -run TestJunos     # one test
go test ./cmd/c3 -update            # rewrite testdata/golden after an intended report change
go build -o c3 ./cmd/c3
./c3 -policy policy.yml configs/
```

## Architecture

C3 checks Cisco IOS and Junos configs against a YAML policy and writes CI reports. Everything is in `cmd/c3` (package main):

- `config.go`: platform detection and parsing. IOS lines keep their indent depth; Junos brace configs are flattened to `set` lines. `Config.Blocks(scope)` turns a scope regex into the blocks (interfaces, vty lines, the whole config for global) that rules run against.
- `policy.go`: loads the policy YAML (includes, overrides, ordered by walking yaml.Node), compiles every regex at load time, and evaluates rules (`conditions` filter blocks, `match` checks them; required/forbidden decide which outcome is a violation).
- `main.go`: CLI flags, file collection, scoring, exit codes.
- `report.go`: JSON, SARIF, GitLab Code Quality and Markdown writers.

Patterns match line text with leading whitespace removed. Scope aliases (`interfaces`, `vty`) are resolved per platform in `scopeAliases`.

The IOS fixtures in `testdata/configs` were checked against the original Python C3. `TestIOSFixturesMatchPythonC3` locks in those results.
