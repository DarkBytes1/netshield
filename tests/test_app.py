import os
import tempfile
import unittest

import app as netshield_app
from capture import VALID_ATTACK_TYPES, generate_flow_by_type, generate_simulated_flow
from database import NetShieldDB
from detector import NetShieldDetector
from intel import lookup_indicator, lookup_vendor
from reports import build_report_summary, generate_alerts_csv, generate_report_pdf


class TestNetShieldDetector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = NetShieldDetector()

    def test_metadata_loaded(self):
        self.assertIn("accuracy", self.detector.metadata)
        self.assertIn("models", self.detector.metadata)
        self.assertIn("feature_importances", self.detector.metadata)
        self.assertIn("confusion_matrix", self.detector.metadata)
        self.assertGreater(self.detector.metadata["accuracy"], 0.9)

    def test_detects_all_flow_types(self):
        for attack_type in (
            "Normal",
            "PortScan",
            "SYNFlood",
            "DDoS",
            "BruteForce",
            "ARPSpoofing",
            "DNSAnomaly",
            "SuspiciousConnection",
            "DataExfiltration",
        ):
            self.detector.clear_history()
            flow = generate_flow_by_type(attack_type)
            result = self.detector.analyze_flow(flow, use_window=False)
            self.assertIn("risk_score", result)
            self.assertIn("mitre_id", result)
            self.assertIn("detection_source", result)
            self.assertIn("evidence", result)
            if attack_type == "Normal":
                self.assertEqual(result["attack_type"], "Normal")
                self.assertFalse(result["is_threat"])
            else:
                self.assertTrue(result["is_threat"], f"Expected threat for {attack_type}, got {result}")

    def test_window_portscan(self):
        self.detector.clear_history()
        for port in range(1000, 1012):
            flow = generate_flow_by_type("Normal")
            flow["src_ip"] = "10.99.99.99"
            flow["mac_addr"] = "AA:BB:CC:DD:EE:FF"
            flow["dst_port"] = port
            flow["is_syn"] = 1
            result = self.detector.analyze_flow(flow, use_window=True)
        self.assertEqual(result["attack_type"], "PortScan")
        self.assertTrue(result["is_threat"])
        self.detector.clear_history()

    def test_simulated_flow_structure(self):
        flow = generate_simulated_flow()
        for key in ("src_ip", "dst_ip", "src_port", "dst_port", "direction", "app_protocol", "protocol_num"):
            self.assertIn(key, flow)

    def test_proc_net_parsers(self):
        from capture import _parse_proc_ipv4, read_proc_arp, read_proc_connections, read_proc_dev_stats

        ip, port = _parse_proc_ipv4("0100007F:1F40")
        self.assertEqual((ip, port), ("127.0.0.1", 8000))
        self.assertIsInstance(read_proc_arp(), list)
        self.assertIsInstance(read_proc_dev_stats(), dict)
        self.assertIsInstance(read_proc_connections(), list)


class TestThreatIntelAndReports(unittest.TestCase):
    def test_vendor_and_intel_lookup(self):
        self.assertEqual(lookup_vendor("3C:22:FB:11:22:33"), "Apple Inc.")
        bad = lookup_indicator("185.220.101.4")
        self.assertEqual(bad["reputation"], "malicious")
        priv = lookup_indicator("192.168.1.10")
        self.assertEqual(priv["reputation"], "clean")
        dom = lookup_indicator("fastflux-dns.xyz")
        self.assertEqual(dom["reputation"], "malicious")

    def test_db_reports_csv_and_pdf(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = NetShieldDB(db_path=os.path.join(tmp, "test.db"))
            try:
                det = NetShieldDetector()
                res = det.analyze_flow(generate_flow_by_type("DDoS"))
                alert = db.record_alert(res, suppress_seconds=0)
                self.assertIn("id", alert)
                inc = db.correlate_or_create_incident(alert, auto_risk=50)
                self.assertIsNotNone(inc)
                db.record_traffic_point("12:00:00", 5, 1, 2048, 12.5)

                summary = build_report_summary(db, period="daily")
                self.assertEqual(summary["total_alerts"], 1)
                self.assertEqual(summary["total_incidents"], 1)

                csv_text = generate_alerts_csv(db.list_alerts())
                self.assertIn("attack_type", csv_text)
                self.assertIn("DDoS", csv_text)

                pdf_bytes = generate_report_pdf(summary)
                self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
                self.assertIn(b"%%EOF", pdf_bytes)
            finally:
                db.close()


class TestNetShieldAPI(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        netshield_app.state.reset_stats(clear_db=True)
        netshield_app.state.mode = "simulate"
        netshield_app.state.running = True
        netshield_app.state.last_error = None

    async def test_health_and_model_info(self):
        health = await netshield_app.health()
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["version"], "2.0.0")
        info = await netshield_app.model_info()
        self.assertIn("baseline", info)

    async def test_alerts_ack_dismiss_incidents_and_block(self):
        res = await netshield_app.simulate_attack(
            netshield_app.SimulateAttackRequest(attack_type="DDoS", count=2)
        )
        self.assertEqual(res["injected"], 2)
        alert_id = res["results"][0]["id"]

        acked = await netshield_app.ack_alert(alert_id)
        self.assertEqual(acked["status"], "acknowledged")
        dismissed = await netshield_app.dismiss_alert(alert_id)
        self.assertEqual(dismissed["status"], "dismissed")

        incidents = await netshield_app.list_incidents()
        self.assertGreaterEqual(len(incidents["incidents"]), 1)
        inc_id = incidents["incidents"][0]["id"]
        noted = await netshield_app.add_incident_note(inc_id, netshield_app.IncidentNoteRequest(text="Checked logs"))
        self.assertGreaterEqual(len(noted["notes"]), 1)
        updated = await netshield_app.update_incident(inc_id, netshield_app.IncidentUpdateRequest(status="resolved"))
        self.assertEqual(updated["status"], "resolved")

        blocked = await netshield_app.block_ip(netshield_app.BlockIPRequest(ip="185.220.101.4", reason="Test block"))
        self.assertEqual(blocked["ip"], "185.220.101.4")
        removed = await netshield_app.unblock_ip("185.220.101.4")
        self.assertEqual(removed["status"], "removed")

    async def test_devices_topology_intel_settings(self):
        devs = await netshield_app.get_devices()
        self.assertGreaterEqual(len(devs["devices"]), 5)
        topo = await netshield_app.get_topology()
        self.assertGreaterEqual(len(topo["nodes"]), 5)
        intel = await netshield_app.intel_lookup("185.220.101.4")
        self.assertEqual(intel["reputation"], "malicious")
        await netshield_app.put_settings(netshield_app.SettingsUpdateRequest(updates={"port_scan_threshold": 12}))
        s = await netshield_app.get_settings()
        self.assertEqual(s["port_scan_threshold"], 12)
        await netshield_app.put_settings(netshield_app.SettingsUpdateRequest(updates={"port_scan_threshold": 10}))

    async def test_index_html_contains_all_pages(self):
        response = await netshield_app.index()
        with open(response.path, "r", encoding="utf-8") as f:
            html = f.read()
        for page_id in ("dashboard", "monitor", "devices", "threats", "ai", "intel", "alerts", "incidents", "reports", "settings"):
            self.assertIn(f'id="page-{page_id}"', html)
        self.assertIn("connectWS()", html)

    async def test_valid_attack_types(self):
        for t in ("Normal", "PortScan", "SYNFlood", "DDoS", "BruteForce", "ARPSpoofing", "DNSAnomaly", "SuspiciousConnection", "DataExfiltration", "Anomaly"):
            self.assertIn(t, VALID_ATTACK_TYPES)

    async def test_mode_switch_resets_graph_and_counters(self):
        await netshield_app.simulate_attack(
            netshield_app.SimulateAttackRequest(attack_type="DDoS", count=2)
        )
        netshield_app.state.timeline.append({"label": "12:00:00", "normal": 1, "threat": 2, "bytes": 500})
        self.assertGreater(netshield_app.state.total_packets, 0)
        self.assertEqual(len(netshield_app.state.timeline), 1)

        await netshield_app.update_mode(netshield_app.ModeRequest(mode="live"))
        self.assertEqual(netshield_app.state.total_packets, 0)
        self.assertEqual(len(netshield_app.state.timeline), 0)
        netshield_app.state.stop_sniffer()
        await netshield_app.update_mode(netshield_app.ModeRequest(mode="simulate"))

        saved = await netshield_app.get_saved_flows(mode="simulate", limit=10)
        self.assertGreaterEqual(saved["total_saved"], 2)
        csv_resp = await netshield_app.export_flows_csv(mode="simulate")
        self.assertIn(b"capture_source", csv_resp.body)


if __name__ == "__main__":
    unittest.main()
