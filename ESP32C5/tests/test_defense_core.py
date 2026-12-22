"""Compile and execute the real unified defense core on the host."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def wsl_path(path):
    path = Path(path).resolve()
    return f"/mnt/{path.drive.rstrip(':').lower()}/{path.relative_to(path.anchor).as_posix()}"


class DefenseCoreTest(unittest.TestCase):
    def test_deauth_and_output(self):
        compiler = shutil.which(os.environ.get("CC", "cc"))
        self.assertTrue(compiler or shutil.which("wsl.exe"), "host C compiler required")
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "defense_core_test"
            sources = [ROOT / f"{name}" for name in (
                "tests/defense_core_test.c", "main/defense_core.c",
                "main/defense_evil_twin.c",
                "main/defense_sae_rate.c",
                "main/defense_wps_sequence.c", "main/wifi_shield_wps.c",
                "main/wps_guard_core.c", "main/sae_guard_core.c",
                "main/sae_guard_parser.c",
                "main/csa_detector_core.c", "main/wifi_trust_core.c",
                "main/sniffer_extended.c")]
            flags = ["-std=c11", "-Wall", "-Wextra", "-Werror"]
            if compiler:
                command = [compiler, *flags, "-I", str(ROOT / "main"),
                           *map(str, sources), "-o", str(binary)]
                run = [str(binary)]
            else:
                command = ["wsl.exe", "cc", *flags, "-I", wsl_path(ROOT / "main"),
                           *map(wsl_path, sources), "-o", wsl_path(binary)]
                run = ["wsl.exe", wsl_path(binary)]
            built = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            result = subprocess.run(run, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("PASS: defense core", result.stdout)


if __name__ == "__main__":
    unittest.main()
