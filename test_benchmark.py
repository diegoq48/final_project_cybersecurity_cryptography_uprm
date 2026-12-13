"""Audit the published Task 5 measurements without rerunning network services."""

import csv
from hashlib import sha256
from pathlib import Path
from statistics import mean, median, stdev
import unittest


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with Path(__file__).with_name("benchmark.csv").open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        cls.summary = {r["experiment"]: r for r in rows if r["table"] == "summary"}
        cls.samples = [r for r in rows if r["table"] == "message"]
        cls.controls = [r for r in rows if r["table"] == "control_message"]
        cls.control_summary, = [r for r in rows if r["table"] == "control_summary"]

    def test_table_four(self):
        self.assertEqual(set(self.summary), {f"E{i}" for i in range(1, 7)})
        for exp, summary in self.summary.items():
            with self.subTest(experiment=exp):
                group = [r for r in self.samples if r["experiment"] == exp]
                count = len(group)
                self.assertGreaterEqual(count, 10)
                self.assertEqual(len({r["session"] for r in group}), count)
                self.assertEqual(int(summary["messages"]), count)
                self.assertEqual(int(summary["latency_samples"]), count)
                times = [float(r["latency_ms"]) for r in group]
                self.assertAlmostEqual(float(summary["latency_ms"]), mean(times))
                self.assertAlmostEqual(float(summary["median_latency_ms"]), median(times))
                self.assertAlmostEqual(float(summary["latency_sd_ms"]), stdev(times))
                for field in ("server_receive_ms", "server_verdict_ms", "server_ack_ms"):
                    self.assertAlmostEqual(float(summary[field]), mean(float(r[field]) for r in group))
                if exp in ("E3", "E6"):
                    for field in ("attempted", "modified", "accepted_modified"):
                        self.assertEqual(int(summary[field]), sum(int(r[field]) for r in group))
                    self.assertEqual(int(summary["attempted"]), count)
                    self.assertAlmostEqual(float(summary["success_pct"]),
                                           100 * int(summary["accepted_modified"]) / count)
                else:
                    self.assertEqual(summary["success_pct"], "")
                if exp in ("E2", "E5"):
                    self.assertEqual(int(summary["readable"]), count if exp == "E2" else 0)
                if exp in ("E4", "E5", "E6"):
                    self.assertEqual(int(summary["key_sessions"]), count)
                    self.assertAlmostEqual(float(summary["key_ms"]), mean(float(r["key_ms"]) for r in group))
                else:
                    self.assertEqual(summary["key_ms"], "")
        plain = float(self.summary["E1"]["latency_ms"])
        secure = self.summary["E4"]
        delta = float(secure["latency_ms"]) - plain
        self.assertAlmostEqual(float(secure["overhead_ms"]), delta)
        self.assertAlmostEqual(float(secure["overhead_pct"]), 100 * delta / plain, places=5)

    def test_endpoint_evidence(self):
        for r in self.samples:
            exp = r["experiment"]
            with self.subTest(experiment=exp, session=r["session"]):
                self.assertEqual(r["client_sent"], "Value = 100")
                self.assertEqual(r["client_echo"], r["client_sent"])
                self.assertEqual(r["server_received"], "Value = 900" if exp == "E3" else "Value = 100")
                self.assertEqual((r["server_accepted"], r["ack_confirmed"]), ("1", "1"))
                self.assertEqual(r["sent_sha256"] != r["forwarded_sha256"], exp == "E3")
                if exp in ("E1", "E2", "E3"):
                    self.assertEqual(r["sent_sha256"], sha256(r["client_sent"].encode()).hexdigest())
                    self.assertEqual(r["forwarded_sha256"], sha256(r["server_received"].encode()).hexdigest())
                if exp in ("E2", "E5"):
                    self.assertTrue(r["relay_display"])
                    self.assertEqual(r["client_sent"] in r["relay_display"], exp == "E2")
                    self.assertEqual(int(r["readable"]), int(exp == "E2"))
                if exp in ("E3", "E6"):
                    self.assertEqual(r["attempted"], "1")
                    self.assertEqual(int(r["modified"]), int(exp == "E3"))
                    self.assertEqual(r["accepted_modified"], r["modified"])
                self.assertTrue(0 < float(r["server_receive_ms"]) <= float(r["server_verdict_ms"])
                                <= float(r["latency_ms"]) <= float(r["server_ack_ms"]))

    def test_keys_and_negative_controls(self):
        ids = set()
        for r in self.samples + self.controls:
            if r["security"] == "KDC + AES":
                self.assertEqual(len(bytes.fromhex(r["session_id"])), 16)
                self.assertNotIn(r["session_id"], ids)
                ids.add(r["session_id"])
                self.assertEqual((r["fresh_key"], r["key_confirmed"]), ("1", "1"))
                self.assertGreater(float(r["key_ms"]), 0)
        self.assertEqual(len(self.controls), int(self.summary["E6"]["messages"]))
        self.assertEqual(int(self.control_summary["wrong_key_rejected"]), len(self.controls))
        self.assertEqual(int(self.control_summary["accepted_modified"]), 0)
        for r in self.controls:
            self.assertEqual(r["wrong_key_rejected"], "1")
            self.assertNotEqual(r["intact_sha256"], r["sent_sha256"])
            self.assertEqual(r["sent_sha256"], r["forwarded_sha256"])
            self.assertEqual(r["server_verdict"], "authentication failed")
            self.assertEqual((r["server_accepted"], r["ack_confirmed"]), ("0", "0"))
            self.assertTrue(0 < float(r["server_receive_ms"]) <= float(r["rejection_ms"]))
            self.assertEqual(r["latency_ms"] + r["client_echo"] + r["server_received"], "")


if __name__ == "__main__":
    unittest.main()
