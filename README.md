# mcp-config-risk-scan

![mcp-config-risk-scan demo](demo.png)

**Score every MCP server in your client config 0–100 and get the exact fix for each risky launch — in 0.065 seconds (median of 7 `--demo` runs, measured 2026-12-06).** It catches the launches that turn a helpful tool into a liability: shell wrappers, unpinned `npx`/`uvx` packages, filesystem servers scoped to `/`, plaintext tokens in `env`, cleartext remote endpoints, and TLS verification switched off. Secret values are never printed.

## Why now

MCP is where agents get hands. On 2026-12-05/06, the official MCP Servers v2.7.0 release fixed 32 security advisories, and Chrome DevTools MCP sat on GitHub Trending — more servers, installed faster, reviewed less. A generic secret scanner cannot tell you that `npx -y @scope/server /` is three separate risks. This tool reads MCP launch semantics specifically and turns them into a scorecard you can act on before the next agent session.

## Quick start (30 seconds, zero setup)

```bash
git clone https://github.com/Mahgal/mcp-config-risk-scan.git
cd mcp-config-risk-scan
python3 mcp_config_risk_scan.py --demo
python3 mcp_config_risk_scan.py ~/.config/Claude/claude_desktop_config.json
python3 mcp_config_risk_scan.py .vscode/mcp.json --json
```

Python 3.9+, standard library only. JSON and JSONC (comments, trailing commas) are both accepted. The tool never starts a server and never connects anywhere.

## Before / after

Before: a config pasted from a README months ago — nobody remembers which server can read the whole disk. After: one table, one score per server, one fix per finding.

Real output of `python3 mcp_config_risk_scan.py --demo` (captured verbatim to `demo.txt`; the demo exits 1 by design):

```text
mcp-config-risk-scan  4 server(s)
Server                Score Grade  Top risk
------------------------------------------------------------------------------
files-everything         35     D  unpinned-package
shell-helper             75     B  shell-wrapper
remote-search            80     B  cleartext-remote
pinned-git              100     A  none

files-everything: [medium] npx package is not pinned to a version
  fix: pin the exact version you reviewed (package@x.y.z or package==x.y.z)
files-everything: [medium] npx -y auto-accepts package installation prompts
  fix: install once yourself, then drop -y
files-everything: [high] filesystem scope is broad: /
  fix: scope the server to the one project directory it needs
files-everything: [high] env GITHUB_TOKEN holds a plaintext secret (value redacted)
  fix: replace it with a reference such as ${GITHUB_TOKEN} and keep the value in your secret store
shell-helper: [high] server launches through a shell wrapper
  fix: call the server binary directly so arguments cannot be reinterpreted by a shell
remote-search: [high] remote MCP endpoint uses cleartext http: search.example.invalid
  fix: use https so tool calls and results cannot be read or altered in transit
pinned-git: no findings

3 server(s) have high-severity launch risks. Fix those before the next agent session.
```

Exit codes: `0` when every server scores at least `--fail-under` (default 70), `1` below it, `2` on unreadable input or no servers found. Use `--fail-under 90` as a CI gate for shared agent configs.

Honest boundary: this audits launch configuration, not server code. A pinned, narrowly scoped server can still be malicious; pinning makes the version you reviewed the version that runs, and scoping limits the blast radius if it misbehaves.

## Tests

```bash
python3 tests/test_mcp_config_risk_scan.py   # 9/9, stdlib only
```

Covers JSONC parsing, scoped-package pinning, secret redaction (the test asserts the secret never appears in text or JSON output), env references, broad filesystem scope, shell wrappers, cleartext remotes, localhost exceptions, and exit codes.

## License

MIT

## Part of the agent-audit toolkit

Small, stdlib-only, read-only auditors for AI-agent setups — each one screen, one score:

- [agent-skills-audit](https://github.com/Mahgal/agent-skills-audit) — audit a skills repo before you install it
- [skill-egress-audit](https://github.com/Mahgal/skill-egress-audit) — undisclosed network egress in skills
- [mcp-config-risk-scan](https://github.com/Mahgal/mcp-config-risk-scan) — risky MCP server configs
- [agent-memory-check](https://github.com/Mahgal/agent-memory-check) — can your agent memory folder be trusted?
- [gguf-context-budget](https://github.com/Mahgal/gguf-context-budget) — largest GGUF context that fits your RAM

If one of these saved you a bad install, a star helps other builders find it. Issues and PRs welcome — see CONTRIBUTING.md.
