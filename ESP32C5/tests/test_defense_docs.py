"""Check the published UART examples against the current defense formatter."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DefenseDocsTest(unittest.TestCase):
    def test_commands_and_examples(self):
        cli = (ROOT / "main/defense.c").read_text(encoding="utf-8")
        core = (ROOT / "main/defense_core.c").read_text(encoding="utf-8")
        docs = (ROOT / "docs/defense-uart-contract.md").read_text(encoding="utf-8")
        overview = (ROOT / "docs/komendy-defensywne-janos.md").read_text(encoding="utf-8")
        registry = (ROOT / "main/main.c").read_text(encoding="utf-8")
        self.assertIn('strcmp(argv[1], "start")', cli)
        self.assertIn('strcmp(argv[1], "status")', cli)
        self.assertIn('strcmp(argv[1], "stop")', cli)
        self.assertTrue('.func = &defense_command,' in registry)
        self.assertTrue('.command = "defense"' in registry)
        for command in ("defense start", "defense start --only 1",
                        "defense status", "defense stop"):
            self.assertIn(command, docs)
        for name in ("deauth", "csa", "wps", "sae", "trust", "twin", "pmkid"):
            self.assertTrue(f'return "{name}";' in core, name)
            self.assertIn(f"`{name}`", docs)
        for kind in ("evil_twin_suspect", "csa_redirect_empty",
                     "csa_unverified", "sae_commit_flood",
                     "sae_token_burst_suspect", "wps_pin_brute_suspect",
                     "pmkid_half_handshake", "pmkid_m2_seen", "pmkid_unverified"):
            self.assertTrue(f'"{kind}"' in core, kind)
            self.assertIn(f"`{kind}`", docs)
        status = next(line for line in docs.splitlines()
                      if line.startswith("[DEFENSE] STATUS "))
        formatter = core[core.index("int defense_format_status("):]
        for key in re.findall(r"\b([A-Z][A-Z_0-9]*)=%u", formatter.split("status->running")[0]):
            self.assertIn(f"{key}=", status)
        alert = next(line for line in docs.splitlines()
                     if line.startswith("[DEFENSE] ALERT SOURCE=twin"))
        self.assertRegex(alert, r"^\[DEFENSE\] ALERT SOURCE=twin TYPE=evil_twin_suspect "
                                r"BSSID=(?:[0-9A-F]{2}:){5}[0-9A-F]{2} CH=\d+ SEVERITY=warn$")
        for retained in ("`deauth_detector`", "`start_antisurveillance`",
                         "`client_isolation_audit`", "`router_audit`"):
            self.assertIn(retained, overview)
        self.assertNotIn("wifi_shield start", overview)


if __name__ == "__main__":
    unittest.main()
