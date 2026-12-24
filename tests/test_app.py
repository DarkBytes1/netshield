import json
import unittest

import app as netshield_app
from capture import VALID_ATTACK_TYPES, generate_flow_by_type, generate_simulated_flow
from detector import NetShieldDetector


class TestNetShieldDetector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = NetShieldDetector()

    def test_metadata_loaded(self):
        self.assertIn("accuracy", self.detector.metadata)
        self.assertIn("classes", self.detector.metadata)
        self.assertGreater(self.detector.metadata["accuracy"], 0.9)

    def test_detects_each_flow_type(self):
        for attack_type in ("Normal", "PortScan", "DDoS", "BruteForce", "DataExfiltration"):
            flow = generate_flow_by_type(attack_type)
            result = self.detector.analyze_flow(flow, use_window=False)
            self.assertEqual(result["src_ip"], flow["src_ip"])
            self.assertIn("severity", result)
            self.assertIn("confidence", result)
            if attack_type == "Normal":
                self.assertEqual(result["attack_type"], "Normal")
                self.assertFalse(result["is_threat"])
            else:
                self.assertTrue(result["is_threat"])
                self.assertEqual(result["attack_type"], attack_type)

    def test_anomaly_and_window_portscan(self):
        self.detector.clear_history()
        for port in range(1000, 1012):
            flow = generate_flow_by_type("Normal")
            flow["src_ip"] = "10.99.99.99"
            flow["dst_port"] = port
            flow["is_syn"] = 1
            result = self.detector.analyze_flow(flow, use_window=True)
        self.assertEqual(result["attack_type"], "PortScan")
        self.assertTrue(result["is_threat"])
        self.detector.clear_history()
        self.assertEqual(len(self.detector.ip_history), 0)

    def test_simulated_flow_structure(self):
        flow = generate_simulated_flow()
        for key in ("src_ip", "dst_ip", "dst_port", "packet_size", "packets_per_sec", "protocol_num"):
            self.assertIn(key, flow)


class TestNetShieldAPI(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        netshield_app.state.reset_stats()
        netshield_app.state.mode = "simulate"
        netshield_app.state.running = True
        netshield_app.state.last_error = None

    async def test_health_and_model_info(self):
        health = await netshield_app.health()
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["mode"], "simulate")
        info = await netshield_app.model_info()
        self.assertIn("features", info)

    async def test_simulate_attack_and_alerts_and_clear(self):
        res = await netshield_app.simulate_attack(
            netshield_app.SimulateAttackRequest(attack_type="DDoS", count=3)
        )
        self.assertEqual(res["injected"], 3)

        stats = await netshield_app.get_stats()
        self.assertEqual(stats["total_packets"], 3)
        self.assertEqual(stats["total_threats"], 3)
        self.assertGreaterEqual(stats["threat_rate"], 100.0)
        self.assertEqual(len(stats["recent_events"]), 3)

        crit_alerts = await netshield_app.get_alerts(severity="CRITICAL", limit=10)
        self.assertEqual(len(crit_alerts["alerts"]), 3)

        cleared = await netshield_app.clear_stats()
        self.assertEqual(cleared["status"], "cleared")
        stats_after = await netshield_app.get_stats()
        self.assertEqual(stats_after["total_packets"], 0)
        self.assertEqual(stats_after["total_threats"], 0)

    async def test_mode_toggle_pause_resume(self):
        res = await netshield_app.update_mode(netshield_app.ModeRequest(running=False))
        self.assertFalse(res["running"])
        res2 = await netshield_app.update_mode(netshield_app.ModeRequest(running=True, mode="simulate"))
        self.assertTrue(res2["running"])
        self.assertEqual(res2["mode"], "simulate")

    async def test_index_html_served(self):
        response = await netshield_app.index()
        self.assertTrue(response.path.endswith("static/index.html"))
        with open(response.path, "r", encoding="utf-8") as f:
            html = f.read()
        self.assertIn("</html>", html)
        self.assertIn("connectWS()", html)

    async def test_valid_attack_types_present(self):
        for t in ("Normal", "PortScan", "DDoS", "BruteForce", "DataExfiltration", "Anomaly"):
            self.assertIn(t, VALID_ATTACK_TYPES)


if __name__ == "__main__":
    unittest.main()
