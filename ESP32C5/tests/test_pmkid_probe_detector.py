"""Compile and run the bounded Authentication-to-Association correlator."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def wsl_path(path):
    path = Path(path).resolve()
    return f"/mnt/{path.drive.rstrip(':').lower()}/{path.relative_to(path.anchor).as_posix()}"


class PmkidProbeDetectorTests(unittest.TestCase):
    def test_sequences_timeouts_malformed_and_eviction(self):
        with tempfile.TemporaryDirectory(prefix="janos-pmkid-probe-") as tmp:
            executable = Path(tmp) / "pmkid-probe-detector-test"
            command = [
                shutil.which(os.environ.get("CC", "gcc")) or "cc",
                "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-I", str(ROOT / "main"),
                str(ROOT / "tests/pmkid_probe_detector_test.c"),
                str(ROOT / "main/pmkid_probe_detector.c"),
                "-o", str(executable),
            ]
            compiler = shutil.which(os.environ.get("CC", "gcc"))
            if not compiler:
                self.assertTrue(shutil.which("wsl.exe"), "host C compiler required")
                command = ["wsl.exe", "cc", *command[1:8], "-I", wsl_path(ROOT / "main"),
                           wsl_path(ROOT / "tests/pmkid_probe_detector_test.c"),
                           wsl_path(ROOT / "main/pmkid_probe_detector.c"),
                           "-o", wsl_path(executable)]
                run = ["wsl.exe", wsl_path(executable)]
            else:
                run = [str(executable)]
            built = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            completed = subprocess.run(
                run, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(completed.returncode, 0,
                             completed.stdout + completed.stderr)
            self.assertEqual(completed.stdout, "PMKID probe detector: PASS\n")


if __name__ == "__main__":
    unittest.main()
