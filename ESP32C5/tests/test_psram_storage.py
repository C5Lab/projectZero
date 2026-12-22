"""PSRAM ownership checks for the current Defense and retained features."""

from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def wsl_path(path):
    path = Path(path).resolve()
    return (f"/mnt/{path.drive.rstrip(':').lower()}/"
            f"{path.relative_to(path.anchor).as_posix()}")


class PsramStorageTest(unittest.TestCase):
    def test_transactional_allocator_rolls_back_without_internal_fallback(self):
        with tempfile.TemporaryDirectory(prefix="janos-psram-storage-") as directory:
            executable = Path(directory) / "psram_storage_test"
            compiler = shutil.which(os.environ.get("CC", "")) or next(
                (shutil.which(name) for name in ("cc", "gcc", "clang")
                 if shutil.which(name)), None)
            sources = [ROOT / "tests/psram_storage_test.c",
                       ROOT / "main/janos_psram_storage.c"]
            flags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic"]
            if compiler:
                command = [compiler, *flags, "-I", str(ROOT / "main"),
                           *map(str, sources), "-o", str(executable)]
                run = [str(executable)]
            else:
                self.assertIsNotNone(shutil.which("wsl.exe"),
                                     "host C compiler required")
                command = ["wsl.exe", "cc", *flags, "-I", wsl_path(ROOT / "main"),
                           *map(wsl_path, sources), "-o", wsl_path(executable)]
                run = ["wsl.exe", wsl_path(executable)]
            built = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            result = subprocess.run(run, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.strip(),
                             "PASS: transactional PSRAM storage")

    def test_permanent_defense_storage_uses_spiram_only(self):
        main = (ROOT / "main/main.c").read_text(encoding="utf-8")
        cmake = (ROOT / "main/CMakeLists.txt").read_text(encoding="utf-8")
        router = (ROOT / "main/router_audit.c").read_text(encoding="utf-8")
        self.assertIn('"janos_psram_storage.c"', cmake)
        self.assertIn("janos_psram_allocate_all", main)
        self.assertIn("MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT", main)
        self.assertIn("heap_caps_aligned_calloc", main)
        self.assertRegex(main, r"wifi_security_runtime_t\s+\*runtime\s*;")
        self.assertRegex(main, r"StackType_t\s+\*worker_stack\s*;")
        self.assertRegex(router,
                         r"static\s+router_audit_command_state_t\s+\*command_state\s*;")
        alloc = main.split("static bool init_feature_psram_storage", 1)[1].split(
            "\n}\n", 1)[0]
        for token in ("&security_platform.runtime", "&security_platform.worker_stack",
                      "&defense_output_queue_buffer", "&defense_output_task_stack",
                      "&defense_core_storage", "&router_audit_scratch",
                      "&router_audit_command_workspace", "MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT"):
            with self.subTest(token=token):
                self.assertIn(token, alloc)
        for retired in ("&wifi_shield_retained_storage", "&wps_guard_output_queue_buffer",
                        "&sae_guard_output_queue_buffer", "&wifi_trust_output_queue_buffer"):
            self.assertNotIn(retired, alloc)

    def test_selected_snapshot_is_spiram_and_wiped_on_release(self):
        main = (ROOT / "main/main.c").read_text(encoding="utf-8")
        snapshot = main.split("static bool defense_scan_snapshot", 1)[1].split(
            "\n}\n", 1)[0]
        release = main.split("static void defense_scan_release", 1)[1].split(
            "\n}\n", 1)[0]
        self.assertIn("if (!only)", snapshot)
        self.assertIn("heap_caps_calloc", snapshot)
        self.assertIn("MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT", snapshot)
        self.assertIn("defense_copy_target", snapshot)
        self.assertIn("bytes[i] = 0U", release)
        self.assertIn("heap_caps_free(targets)", release)

    def test_wifi_init_no_mem_is_propagated_without_abort(self):
        main = (ROOT / "main/main.c").read_text(encoding="utf-8")
        body = main.split("static esp_err_t wifi_init_ap_sta(void) {", 1)[1].split(
            "\n}\n\nstatic esp_err_t wifi_country_save", 1)[0]
        prepare = main.split("static esp_err_t wifi_prepare_sta_driver(void) {", 1)[1].split(
            "\n}\n\nstatic esp_err_t wifi_init_ap_sta", 1)[0]
        self.assertNotIn("ESP_ERROR_CHECK", prepare)
        self.assertNotIn("esp_netif_create_default_wifi_sta", prepare)
        self.assertIn("esp_netif_new", prepare)
        self.assertIn("wifi_init_with_configured_country", prepare)
        self.assertIn("wifi_prepare_sta_driver()", body)
        boot = main.split("void app_main(void) {", 1)[1]
        self.assertRegex(boot, r"if \(!init_psram_buffers\(\)\)\s*\{")
        self.assertRegex(boot, r"if \(!init_feature_psram_storage\(\)\)\s*\{\s*"
                               r"deinit_psram_buffers\(\);")


if __name__ == "__main__":
    unittest.main()
