"""Check that the public Defense contract matches the registered command."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class DefenseDocumentationTests(unittest.TestCase):
    def test_registered_commands_and_global_stop(self):
        source = (ROOT / "main/main.c").read_text(encoding="utf-8")
        self.assertIn('{ "defense",', source)
        self.assertIn('{ "deauth_detector",', source)
        self.assertNotIn('{ "deauth_detector_v2",', source)
        stop = source.split("static int cmd_stop(int argc, char **argv) {", 1)[1]
        self.assertLess(stop.index("defense_stop(5000)"),
                        stop.index("wifi_security_runtime_stop(5000)"))

    def test_manual_describes_current_safety_limits(self):
        manual = (ROOT / "docs/command-manual.md").read_text(encoding="utf-8")
        contract = (ROOT / "docs/defense-uart-contract.md").read_text(encoding="utf-8")
        for token in ("defense start", "defense start --only",
                      "--active", "WPA2-PSK/CCMP", "pmkid_half_handshake",
                      "evil_twin_suspect", "RX_DROPS", "tx_accepted"):
            with self.subTest(token=token):
                self.assertIn(token, manual + contract)
        for retired in ("deauth_detector_v2", "wifi_shield start",
                        "wps_guard start", "sae_guard start"):
            with self.subTest(retired=retired):
                self.assertNotIn(retired, manual)

    def test_lease_doc_names_current_owner_and_cleanup(self):
        lease = (ROOT / "docs/janos-radio-lease.md").read_text(encoding="utf-8")
        for token in ("SECURITY_MONITOR", "QUARANTINED", "defense stop",
                      "global `stop`", "CLEANUP"):
            with self.subTest(token=token):
                self.assertIn(token, lease)
        self.assertNotIn("SHIELD/QUARANTINED", lease)


if __name__ == "__main__":
    unittest.main()
