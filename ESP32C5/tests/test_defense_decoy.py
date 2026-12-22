"""Compile and execute the real bounded decoy decision core; no RF."""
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


class DefenseDecoyTest(unittest.TestCase):
    def test_gate(self):
        compiler = shutil.which(os.environ.get("CC", "cc"))
        self.assertTrue(compiler or shutil.which("wsl.exe"), "host C compiler required")
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "defense_decoy_test"
            sources = [ROOT / "tests/defense_decoy_test.c",
                       ROOT / "main/defense_decoy.c"]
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
            self.assertIn("PASS: decoy", result.stdout)


if __name__ == "__main__":
    unittest.main()
