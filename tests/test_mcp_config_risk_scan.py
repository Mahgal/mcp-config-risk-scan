#!/usr/bin/env python3
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_config_risk_scan as scan


class McpConfigRiskScanTests(unittest.TestCase):
    def codes(self, config):
        return [f["code"] for r in scan.audit_config(config) for f in r["findings"]]

    def test_jsonc_comments_and_trailing_commas(self):
        config = scan.parse_config_text('{"mcpServers": {"a": {"command": "uvx", "args": ["x==1.0",],},},} // hi')
        self.assertEqual(scan.audit_config(config)[0]["score"], 100)

    def test_unpinned_scoped_package(self):
        config = {"mcpServers": {"a": {"command": "npx", "args": ["@scope/server"]}}}
        self.assertIn("unpinned-package", self.codes(config))

    def test_pinned_scoped_package(self):
        config = {"mcpServers": {"a": {"command": "npx", "args": ["@scope/server@1.2.3"]}}}
        self.assertNotIn("unpinned-package", self.codes(config))

    def test_secret_value_is_redacted(self):
        secret = "ghp_thisMustNeverPrint123"
        config = {"mcpServers": {"a": {"command": "uvx", "args": ["x==1"], "env": {"TOKEN": secret}}}}
        rendered = scan.render(scan.audit_config(config))
        dumped = json.dumps(scan.audit_config(config))
        self.assertNotIn(secret, rendered)
        self.assertNotIn(secret, dumped)
        self.assertIn("plaintext-secret", self.codes(config))

    def test_env_reference_is_not_a_secret_finding(self):
        config = {"mcpServers": {"a": {"command": "uvx", "args": ["x==1"], "env": {"TOKEN": "${TOKEN}"}}}}
        self.assertNotIn("plaintext-secret", self.codes(config))

    def test_broad_filesystem_and_shell(self):
        config = {"mcpServers": {"a": {"command": "bash", "args": ["-c", "run", "/"]}}}
        codes = self.codes(config)
        self.assertIn("shell-wrapper", codes)
        self.assertIn("broad-filesystem", codes)

    def test_cleartext_remote_and_tls_off(self):
        config = {"servers": {"a": {"url": "http://example.com/mcp", "args": ["--insecure"]}}}
        codes = self.codes(config)
        self.assertIn("cleartext-remote", codes)
        self.assertIn("tls-disabled", codes)

    def test_local_http_is_allowed(self):
        config = {"mcpServers": {"a": {"url": "http://127.0.0.1:8765/mcp"}}}
        self.assertEqual(scan.audit_config(config)[0]["score"], 100)

    def test_exit_codes(self):
        self.assertEqual(scan.main(["--demo"]), 1)
        self.assertEqual(scan.main(["/definitely/missing.json"]), 2)
        self.assertEqual(scan.main([]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
