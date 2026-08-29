"""Pruebas del motor de decisión y del cliente DNS.

Lo que más importa aquí no es que el código no reviente, sino que NO produzca
aprobados falsos: una prueba que no se pudo ejecutar jamás debe traducirse en
"todo bien".

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netaudit import dnsclient as dns  # noqa: E402
from netaudit import collect_wifi, report, rules  # noqa: E402


class TestDNSWireFormat(unittest.TestCase):
    def test_query_encoding(self):
        _, packet = dns.build_query("example.com", "A", txid=0x1234)
        # header(12) + 7"example" + 3"com" + \0 + qtype + qclass
        self.assertEqual(packet[:2], b"\x12\x34")
        self.assertIn(b"\x07example\x03com\x00", packet)
        self.assertEqual(packet[-4:], struct.pack("!HH", 1, 1))

    def test_chaos_class_encoded(self):
        _, packet = dns.build_query("id.server", "TXT", qclass=dns.CLASS_CH)
        self.assertEqual(packet[-4:], struct.pack("!HH", 16, 3))

    def test_dnssec_do_bit_sets_edns_record(self):
        _, packet = dns.build_query("example.com", "A", dnssec_ok=True)
        arcount = struct.unpack("!H", packet[10:12])[0]
        self.assertEqual(arcount, 1)
        self.assertIn(struct.pack("!H", 0x8000), packet)  # bit DO

    def test_name_compression_is_followed(self):
        _, query = dns.build_query("example.com", "A", txid=0xABCD)
        response = (
            struct.pack("!HHHHHH", 0xABCD, 0x8180, 1, 1, 0, 0)
            + query[12:]
            + b"\xc0\x0c"  # puntero al nombre de la pregunta
            + struct.pack("!HHIH", 1, 1, 300, 4)
            + bytes([93, 184, 216, 34])
        )
        parsed = dns.parse_response(response)
        self.assertEqual(parsed["answers"][0]["name"], "example.com")
        self.assertEqual(parsed["answers"][0]["value"], "93.184.216.34")

    def test_compression_loop_is_rejected(self):
        # Un puntero que apunta a sí mismo colgaría un parser ingenuo.
        malicious = struct.pack("!HHHHHH", 1, 0x8180, 0, 0, 0, 0) + b"\xc0\x0c"
        with self.assertRaises(dns.DNSError):
            dns._read_name(malicious, 12)

    def test_rcode_names(self):
        header = struct.pack("!HHHHHH", 7, 0x8183, 0, 0, 0, 0)
        self.assertEqual(dns.parse_response(header)["rcode_name"], "NXDOMAIN")


class TestNoFalsePasses(unittest.TestCase):
    """El riesgo más grave del informe es tranquilizar sin haber medido."""

    def test_empty_probes_produce_no_clean_bill(self):
        result = rules.evaluate({})
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["findings"], [])

    def test_failed_bufferbloat_reports_unknown_not_ok(self):
        probes = {"link.bufferbloat": {"ok": False, "reason": "sin carga", "data": {}}}
        findings = rules.evaluate(probes)["findings"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "unknown")

    def test_unmeasured_cgnat_is_unknown(self):
        probes = {"wan.cgnat": {"ok": False, "data": {"status": "unknown"}}}
        findings = rules.evaluate(probes)["findings"]
        self.assertEqual(findings[0].id, "wan.cgnat_unknown")

    def test_broken_rule_does_not_abort_report(self):
        def exploding(_probes):
            raise RuntimeError("boom")

        rules.RULES.append(exploding)
        try:
            result = rules.evaluate({})
            self.assertTrue(any(f.id.startswith("engine.error") for f in result["findings"]))
        finally:
            rules.RULES.remove(exploding)


class TestThresholds(unittest.TestCase):
    def test_bufferbloat_grade_boundaries(self):
        self.assertEqual(rules.bufferbloat_grade(29.9), "A")
        self.assertEqual(rules.bufferbloat_grade(30), "B")
        self.assertEqual(rules.bufferbloat_grade(99), "C")
        self.assertEqual(rules.bufferbloat_grade(199), "D")
        self.assertEqual(rules.bufferbloat_grade(200), "F")

    def test_good_bufferbloat_yields_no_finding(self):
        probes = {"link.bufferbloat": {"ok": True, "data": {"added_latency_ms": 12}}}
        self.assertEqual(rules.evaluate(probes)["findings"], [])

    def test_sqm_limit_is_90pct_of_measured_rate(self):
        probes = {
            "link.bufferbloat": {
                "ok": True,
                "data": {"added_latency_ms": 250, "download_mbps": 300,
                         "idle_median_ms": 10, "loaded_median_ms": 260},
            }
        }
        finding = rules.evaluate(probes)["findings"][0]
        self.assertIn("270 Mbps", finding.decision)

    def test_single_suspect_resolver_is_not_interception(self):
        # Un solo resolver que no responde su huella puede ser política suya.
        probes = {"dns.port53_interception": {"ok": True,
                  "data": {"intercepted": False, "suspected_resolvers": ["quad9"]}}}
        self.assertEqual(rules.evaluate(probes)["findings"], [])

    def test_marginal_channel_gain_does_not_trigger_change(self):
        probes = {
            "wifi.current": {"ok": True, "data": {"channel": 1, "band": "2.4GHz"}},
            "wifi.congestion": {"ok": True, "data": {
                "best_channel_24ghz": 11, "score_24ghz": {1: 1.1, 6: 3.0, 11: 1.0},
                "aps_24ghz": 5}},
        }
        self.assertEqual(rules.evaluate(probes)["findings"], [])

    def test_substantial_channel_gain_triggers_change(self):
        probes = {
            "wifi.current": {"ok": True, "data": {"channel": 6, "band": "2.4GHz"}},
            "wifi.congestion": {"ok": True, "data": {
                "best_channel_24ghz": 1, "score_24ghz": {1: 0.1, 6: 2.6, 11: 0.2},
                "aps_24ghz": 8}},
        }
        findings = rules.evaluate(probes)["findings"]
        self.assertEqual(findings[0].id, "wifi.channel")
        self.assertIn("del 6 al 1", findings[0].title)


class TestWifiScoring(unittest.TestCase):
    def test_distant_neighbour_weighs_less_than_close_one(self):
        close = collect_wifi._signal_weight(-40)
        far = collect_wifi._signal_weight(-85)
        self.assertGreater(close, far)
        self.assertAlmostEqual(collect_wifi._signal_weight(-95), 0.0)

    def test_overlap_decays_to_zero_at_five_channels(self):
        self.assertEqual(collect_wifi._overlap(0), 1.0)
        self.assertEqual(collect_wifi._overlap(5), 0.0)
        self.assertEqual(collect_wifi._overlap(-5), 0.0)
        self.assertGreater(collect_wifi._overlap(2), collect_wifi._overlap(4))

    def test_recommends_least_congested_channel(self):
        networks = [
            {"channel": 6, "band": "2.4GHz", "rssi_dbm": -45},
            {"channel": 6, "band": "2.4GHz", "rssi_dbm": -50},
            {"channel": 1, "band": "2.4GHz", "rssi_dbm": -88},
        ]
        scores = collect_wifi.congestion(networks).data["score_24ghz"]
        # El 6 está saturado; el 1 y el 11 no se solapan con él (5 canales de
        # distancia), pero el 1 carga con el vecino débil que tiene encima,
        # así que el ganador correcto es el 11.
        self.assertGreater(scores[6], scores[1])
        self.assertGreater(scores[1], scores[11])
        self.assertEqual(collect_wifi.congestion(networks).data["best_channel_24ghz"], 11)

    def test_crowded_channel_never_wins(self):
        networks = [{"channel": 11, "band": "2.4GHz", "rssi_dbm": -40} for _ in range(6)]
        probe = collect_wifi.congestion(networks)
        self.assertNotEqual(probe.data["best_channel_24ghz"], 11)

    def test_weak_crypto_detection(self):
        for security in ("WEP", "WPA1 TKIP", "", "OPEN"):
            probe = collect_wifi.current_link(
                [{"ssid": "x", "channel": 6, "band": "2.4GHz", "rssi_dbm": -50,
                  "security": security, "in_use": True}]
            )
            self.assertTrue(probe.data["weak_crypto"], f"debió marcar {security!r} como débil")

    def test_wpa3_is_not_weak(self):
        probe = collect_wifi.current_link(
            [{"ssid": "x", "channel": 36, "band": "5GHz", "rssi_dbm": -50,
              "security": "WPA3 SAE", "in_use": True}]
        )
        self.assertFalse(probe.data["weak_crypto"])
        self.assertTrue(probe.data["wpa3"])


class TestReportSafety(unittest.TestCase):
    def test_redaction_masks_public_ip_and_mac(self):
        text = "IP 201.214.33.7 y MAC a4:83:e7:11:22:33 del router 192.168.1.1"
        masked = report.redact(text)
        self.assertNotIn("201.214.33.7", masked)
        self.assertNotIn("a4:83:e7:11:22:33", masked)
        self.assertIn("192.168.1.1", masked)  # las privadas no identifican tu casa

    def test_html_escapes_ssid_injection(self):
        finding = rules.Finding(
            id="x", domain="wifi", severity="low", title="t",
            evidence="<script>alert(1)</script>", decision="d", why="w",
        )
        out = report.html_report({"score": 90, "counts": {"low": 1}, "findings": [finding]}, {})
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("&lt;script&gt;", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
