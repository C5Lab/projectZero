"""Check the no-scan channel source and the running Defense session path."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DefenseChannels(unittest.TestCase):
    def test_country_band_and_selected_snapshot(self):
        source = (ROOT / "main/main.c").read_text(encoding="utf-8")
        start = source.index("static bool defense_scan_snapshot(")
        end = source.index("static void defense_scan_release(", start)
        snapshot = source[start:end]
        no_scan = snapshot.split("if (!only) {", 1)[1].split("\n    }", 1)[0]
        selected = snapshot.split("\n    }", 1)[1]
        for token in ("esp_wifi_get_country(&country)",
                      "esp_wifi_get_band_mode(&band_mode)",
                      "wifi_channel_policy_classify(&country",
                      "WIFI_CHANNEL_POLICY_NON_DFS"):
            self.assertIn(token, no_scan)
        self.assertNotIn("g_scan_done", no_scan)
        self.assertIn("g_scan_done && g_scan_records_valid", selected)

    def test_session_uses_no_scan_channels_and_reports_tune_failure(self):
        result = subprocess.run([sys.executable, str(ROOT / "tests/test_defense_session.py")],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
