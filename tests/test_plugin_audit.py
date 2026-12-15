import unittest
from security.plugin_audit import audit_source

class PluginAuditTests(unittest.TestCase):
    def test_plain_module_has_no_flags(self):
        self.assertEqual(audit_source("VALUE = 42").status, "NO_STATIC_FLAGS")
    def test_dynamic_exec_is_blocked(self):
        report = audit_source("exec('print(1)')")
        self.assertEqual(report.status, "BLOCKED")
        self.assertTrue(any(x.code == "SUSPICIOUS_CALL" for x in report.findings))
    def test_subprocess_import_is_blocked(self):
        self.assertEqual(audit_source("import subprocess").status, "BLOCKED")
    def test_network_import_requires_review(self):
        self.assertEqual(audit_source("import requests").status, "REVIEW")
    def test_syntax_error_is_blocked(self):
        self.assertEqual(audit_source("def broken(:").status, "BLOCKED")

if __name__ == "__main__":
    unittest.main()
