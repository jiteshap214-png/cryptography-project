"""
Automated Test Suite for Nmap Network Port Scanning & Cybersecurity Risk Assessment System
"""

import io
import json
import unittest

from app import NmapRiskHandler
from database import (
    delete_assessment,
    get_assessment_by_id,
    get_dashboard_stats,
    init_db,
    save_assessment,
)
from engine.lab_scanner import run_authorized_lab_scan, validate_authorized_lab_target
from engine.nmap_xml_parser import NmapXMLParseError, parse_nmap_xml
from engine.risk_engine import assess_nmap_xml
from engine.sample_scenarios import get_scenario_xml, list_scenarios
from engine.vuln_catalog import list_catalog_entries


def _invoke_handler(method: str, path: str, body: dict = None):
    """Execute NmapRiskHandler GET/POST/DELETE in-process without opening OS sockets."""
    handler = NmapRiskHandler.__new__(NmapRiskHandler)
    handler.path = path
    handler.request_version = "HTTP/1.1"
    handler.requestline = f"{method} {path} HTTP/1.1"
    handler.client_address = ("127.0.0.1", 0)
    handler.command = method
    handler.server = type("DummyServer", (), {"server_port": 8090})()
    raw_bytes = json.dumps(body).encode("utf-8") if body is not None else b""
    handler.rfile = io.BytesIO(raw_bytes)
    handler.wfile = io.BytesIO()
    handler.headers = {"Content-Length": str(len(raw_bytes))} if body is not None else {}
    handler._headers_buffer = []

    status_holder = {"code": None}
    orig_send_response = handler.send_response

    def capture_send_response(code, message=None):
        status_holder["code"] = code
        orig_send_response(code, message)

    handler.send_response = capture_send_response

    if method == "GET":
        handler.do_GET()
    elif method == "POST":
        handler.do_POST()
    elif method == "DELETE":
        handler.do_DELETE()

    raw_response = handler.wfile.getvalue().decode("utf-8", errors="replace")
    _, _, response_body = raw_response.partition("\r\n\r\n")
    return status_holder["code"], response_body


class TestNmapRiskSystem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()

    def test_01_xml_parser_valid_and_invalid(self):
        xml = get_scenario_xml("legacy-intranet")
        parsed = parse_nmap_xml(xml)
        self.assertEqual(len(parsed["hosts"]), 1)
        host = parsed["hosts"][0]
        self.assertEqual(host["ip"], "192.168.56.101")
        self.assertEqual(len(host["open_ports"]), 6)
        self.assertIn("Linux", host["top_os"])

        with self.assertRaises(NmapXMLParseError):
            parse_nmap_xml("")
        with self.assertRaises(NmapXMLParseError):
            parse_nmap_xml("<invalid><foo/></invalid>")

    def test_02_multi_host_subnet_parsing(self):
        xml = get_scenario_xml("subnet-audit")
        report = assess_nmap_xml(xml, "Unit Test Subnet")
        self.assertEqual(report["host_count"], 3)
        self.assertEqual(report["total_open_ports"], 9)
        self.assertGreaterEqual(report["risk_score"], 75)
        self.assertEqual(report["risk_level"], "CRITICAL")

    def test_03_risk_scoring_differentiation(self):
        hardened = assess_nmap_xml(get_scenario_xml("hardened-web"), "Hardened Test")
        legacy = assess_nmap_xml(get_scenario_xml("legacy-intranet"), "Legacy Test")
        self.assertEqual(hardened["risk_level"], "LOW")
        self.assertLess(hardened["risk_score"], 25)
        self.assertIn(hardened["grade"], ("A", "A+"))

        self.assertEqual(legacy["risk_level"], "CRITICAL")
        self.assertGreaterEqual(legacy["risk_score"], 75)
        self.assertEqual(legacy["max_cvss"], 10.0)
        self.assertTrue(any("CVE-2011-2523" in f["cve"] for f in legacy["findings"]))
        self.assertTrue(any("CVE-2021-41773" in f["cve"] for f in legacy["findings"]))

    def test_04_vulners_nse_parsing(self):
        vulners_xml = """<?xml version="1.0"?>
        <nmaprun scanner="nmap" args="nmap -sV --script vulners 10.0.0.5">
          <host>
            <status state="up"/>
            <address addr="10.0.0.5" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="8080">
                <state state="open"/>
                <service name="http" product="Apache Tomcat" version="9.0.1"/>
                <script id="vulners" output="CVE-2020-1938  9.8  https://vulners.com/cve/CVE-2020-1938"/>
              </port>
            </ports>
          </host>
        </nmaprun>"""
        report = assess_nmap_xml(vulners_xml)
        self.assertTrue(any("CVE-2020-1938" in f["cve"] for f in report["findings"]))
        self.assertEqual(report["risk_level"], "CRITICAL")

    def test_05_lab_target_scope_enforcement(self):
        self.assertEqual(validate_authorized_lab_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_authorized_lab_target("http://127.0.0.1:8090/dashboard"), "127.0.0.1")
        with self.assertRaises(ValueError):
            validate_authorized_lab_target("8.8.8.8")
        with self.assertRaises(ValueError):
            validate_authorized_lab_target("127.0.0.1; whoami")

        scan_res = run_authorized_lab_scan("http://127.0.0.1:8090/test", profile="quick")
        self.assertIn("<nmaprun", scan_res["xml"])
        parsed = parse_nmap_xml(scan_res["xml"])
        self.assertEqual(parsed["hosts"][0]["ip"], "127.0.0.1")

        # External URL safely performs single-endpoint URL service audit without multi-port scanning
        url_res = run_authorized_lab_scan("https://example.com:8443/login", profile="standard")
        self.assertIn("<nmaprun", url_res["xml"])
        url_parsed = parse_nmap_xml(url_res["xml"])
        self.assertEqual(url_parsed["hosts"][0]["hostname"], "example.com")
        self.assertEqual(url_parsed["hosts"][0]["open_ports"][0]["port"], 8443)

    def test_06_database_and_catalog(self):
        catalog = list_catalog_entries()
        self.assertGreaterEqual(len(catalog), 20)
        scenarios = list_scenarios()
        self.assertEqual(len(scenarios), 4)

        report = assess_nmap_xml(get_scenario_xml("cloud-data-node"), "DB Persistence Test")
        aid = save_assessment(report)
        loaded = get_assessment_by_id(aid)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["id"], aid)
        self.assertTrue(delete_assessment(aid))
        self.assertIsNone(get_assessment_by_id(aid))
        stats = get_dashboard_stats()
        self.assertIn("total_scans", stats)

    def test_07_http_rest_api_and_xss_safety(self):
        # GET /api/system-info
        code, body = _invoke_handler("GET", "/api/system-info")
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(body)["success"])

        # GET /api/scenarios & /api/catalog
        code, body = _invoke_handler("GET", "/api/scenarios")
        self.assertEqual(code, 200)
        self.assertEqual(len(json.loads(body)["data"]), 4)

        code, body = _invoke_handler("GET", "/api/catalog?search=ssh")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(json.loads(body)["data"]), 1)

        # POST /api/analyze-xml with untrusted hostname & label containing script tag
        xss_xml = """<?xml version="1.0"?>
        <nmaprun scanner="nmap">
          <host>
            <status state="up"/>
            <address addr="192.168.1.99" addrtype="ipv4"/>
            <hostnames><hostname name="&lt;script&gt;alert(1)&lt;/script&gt;" type="PTR"/></hostnames>
            <ports>
              <port protocol="tcp" portid="80">
                <state state="open"/>
                <service name="http" product="nginx"/>
              </port>
            </ports>
          </host>
        </nmaprun>"""
        code, body = _invoke_handler("POST", "/api/analyze-xml", {"xml": xss_xml, "source_label": "XSS Check"})
        self.assertEqual(code, 200)
        res_json = json.loads(body)
        self.assertTrue(res_json["success"])
        aid = res_json["assessment_id"]

        # Verify HTML report escapes <script>alert(1)</script>
        code, html_body = _invoke_handler("GET", f"/api/report/{aid}")
        self.assertEqual(code, 200)
        self.assertNotIn("<script>alert(1)</script>", html_body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_body)

        # Verify JSON report export
        code, jbody = _invoke_handler("GET", f"/api/report/{aid}/json")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(jbody)["id"], aid)

        # Verify static index.html serving
        code, index_html = _invoke_handler("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("NMAP-RISK SOC", index_html)

        # Cleanup
        code, del_body = _invoke_handler("DELETE", f"/api/assessments/{aid}")
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(del_body)["success"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
