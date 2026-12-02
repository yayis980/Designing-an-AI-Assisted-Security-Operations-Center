import json
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cisco_to_soc import convert_report, wazuh_event, validate_api_base


class CiscoBridgeTests(unittest.TestCase):
    def test_maps_only_positive_findings(self):
        report = {
            "server_url": "https://team.example/mcp",
            "scan_results": [
                {"item_type": "tool", "tool_name": "demo_tool", "status": "completed", "is_safe": False,
                 "findings": {"yara_analyzer": {"severity": "HIGH", "total_findings": 1,
                                                "threat_names": ["PROMPT INJECTION"], "threat_summary": "Suspicious instruction."}}},
                {"item_type": "tool", "tool_name": "safe_tool", "is_safe": True,
                 "findings": {"yara_analyzer": {"severity": "SAFE", "total_findings": 0}}},
                {"item_type": "tool", "tool_name": "unknown_tool", "is_safe": None,
                 "findings": {"yara_analyzer": {"severity": "UNKNOWN", "total_findings": 0}}},
            ],
        }
        findings = convert_report(report)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["source"], "cisco_mcp_scanner")
        self.assertEqual(finding["scanner_severity"], "high")
        self.assertEqual(finding["tool_name"], "demo_tool")
        self.assertEqual(finding["finding_id"], convert_report(report)[0]["finding_id"])
        self.assertEqual(wazuh_event(finding)["severity"], "HIGH")

    def test_bad_schema_is_rejected(self):
        with self.assertRaises(ValueError):
            convert_report([{"is_safe": False}])

    def test_non_local_http_forbidden(self):
        with self.assertRaises(ValueError):
            validate_api_base("http://192.168.1.2:8000/api/v1/scanner")
        self.assertEqual(validate_api_base("http://127.0.0.1:8000/api/v1/scanner"),
                         "http://127.0.0.1:8000/api/v1/scanner")


if __name__ == "__main__":
    unittest.main()
