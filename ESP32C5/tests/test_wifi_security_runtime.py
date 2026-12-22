"""Host checks for the shared Wi-Fi security runtime and Defence adapter."""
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


class WifiSecurityRuntimeTest(unittest.TestCase):
    def test_runtime_behavior(self):
        with tempfile.TemporaryDirectory(prefix="janos-security-runtime-") as directory:
            executable = Path(directory) / "wifi_security_runtime_test"
            requested = os.environ.get("CC", "")
            compiler = shutil.which(requested) if requested else None
            if compiler is None:
                compiler = next((shutil.which(name) for name in
                                 ("cc", "gcc", "clang") if shutil.which(name)), None)
            flags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic"]
            if os.environ.get("JANOS_TEST_SANITIZERS"):
                flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                          "-fno-sanitize-recover=all"]
            sources = [ROOT / "tests/wifi_security_runtime_test.c",
                       ROOT / "main/wifi_security_runtime.c",
                       ROOT / "main/wifi_security_frame.c",
                       ROOT / "components/janos_wps/janos_radio_lease.c"]
            includes = [ROOT / "main", ROOT / "components/janos_wps/include"]
            if compiler:
                command = [compiler, *flags, *[arg for path in includes for arg in ("-I", str(path))],
                           *map(str, sources), "-o", str(executable)]
                run = [str(executable)]
            elif shutil.which("wsl.exe"):
                command = ["wsl.exe", "cc", *flags,
                           *[arg for path in includes for arg in ("-I", wsl_path(path))],
                           *map(wsl_path, sources), "-o", wsl_path(executable)]
                run = ["wsl.exe", wsl_path(executable)]
            else:
                self.fail("host C compiler required (native or WSL)")
            built = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            result = subprocess.run(run, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.strip(), "PASS: fixed Wi-Fi security runtime")

    def test_defence_adapter_uses_one_runtime_and_stop_order(self):
        source = (ROOT / "main/main.c").read_text(encoding="utf-8")
        callback = source.split("static void wifi_security_promiscuous_callback(", 1)[1]
        callback = callback.split("static void security_worker(", 1)[0]
        self.assertIn("wifi_security_runtime_submit(security_platform.runtime", callback)
        stop = source.split("static int cmd_stop(int argc, char **argv)", 1)[1]
        self.assertLess(stop.index("defense_stop(5000)"),
                        stop.index("wifi_security_runtime_stop(5000)"))
        self.assertNotIn("wifi_shield_stop(5000)", stop)
        self.assertNotIn("wps_guard_stop(5000)", stop)
        self.assertNotIn("sae_guard_stop(5000)", stop)
        self.assertNotIn("wifi_trust_stop(5000)", stop)


if __name__ == "__main__":
    unittest.main()
