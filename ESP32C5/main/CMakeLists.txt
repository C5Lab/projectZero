file(TO_CMAKE_PATH "$ENV{IDF_PATH}" CRACK_WORKER_IDF_PATH)
idf_component_register(SRCS "defense.c" "defense_core.c" "oled_display.c" "main.c" "janos_psram_storage.c" "ota_diag.c" "attack_handshake.c"
                            "led_status_core.c" "led_cli_activity.c" "led_target_cache.c"
                            "handshake_tx_telemetry.c"
                            "handshake_ducb_guard.c"
                            "pmkid_parser.c" "pmkid_capture.c"
                            "crack_worker.c" "crack_worker_core.c" "crack_worker_transfer.c" "crack_worker_crypto.c"
                            "wpa_crypto_primitives.c"
                            "wpa_decoy.c"
                            "fs_core.c" "fs_command.c"
                            "crack_worker_sw_sha1.c" "artifact_inventory_core.c"
                            "wifi_analyzer.c" "wifi_analyzer_core.c" "janos_console_admission.c"
                            "client_isolation_core.c"
                            "client_isolation_runtime.c"
                            "client_isolation_command.c"
                            "router_fingerprint.c"
                            "router_audit_core.c"
                            "router_audit_wire.c"
                            "router_audit.c"
                            "router_cve_db.c"
                            "router_cve_verify.c"
                            "wifi_security_frame.c"
                            "sae_guard_parser.c"
                            "sae_guard_core.c"
                            "sae_guard_wire.c"
                            "sae_guard.c"
                            "wifi_trust_core.c"
                            "wifi_trust_store.c"
                            "wifi_trust_wire.c"
                            "wifi_trust_deadline.c"
                            "wifi_trust.c"
                            "wifi_security_runtime.c"
                            "wifi_shield_cli.c"
                            "wifi_shield_channel.c"
                            "wifi_shield_wps.c"
                            "wifi_shield_core.c"
                            "wifi_shield_wire.c"
                            "wifi_shield_output_platform.c"
                            "wifi_shield_storage_bundle.c"
                            "wifi_shield_time.c"
                            "wifi_shield_campaign.c"
                            "wifi_shield_ap_health.c"
                            "wifi_shield_journal.c"
                            "wifi_shield_summary.c"
                            "wifi_shield_journal_store.c"
                            "wifi_shield_journal_platform.c"
                            "wifi_shield.c"
                            "wps_guard_core.c"
                            "wps_guard_wire.c"
                            "wps_guard.c"
                            "janos_download_flow.c"
                            "sta_mac_boot.c" "sta_mac_command.c" "sta_mac_policy_nvs.c"
                            "wifi_country_policy.c" "wifi_country_store.c" "wifi_country_driver.c"
                            "wifi_channel_policy.c" "bssid_protection.c"
                            "sniffer_extended.c" "csa_detector_core.c" "deauth_target_core.c"
                            "deauth_defence_cli.c"
                            "deauth_defence_core.c"
                            "deauth_defence_runtime.c"
                            "pmkid_probe_detector.c"
                       INCLUDE_DIRS .
                       PRIV_INCLUDE_DIRS "${CRACK_WORKER_IDF_PATH}/components/mbedtls/mbedtls/library"
                       REQUIRES esp_timer esp_wifi esp_event esp_psram nvs_flash 
                                console driver fatfs mbedtls esp-tls esp_http_server 
                                esp_http_client esp_https_ota app_update cjson
                                lwip sdmmc espressif__led_strip bt
                                frame_analyzer hccapx_serializer pcap_serializer sniffer
                                nrf24_jammer zig_recon capture_gateway
                                janos_wps
                                esp_driver_uart esp_driver_gpio esp_driver_spi esp_driver_sdspi
                                esp_lcd esp_driver_i2c
                       PRIV_REQUIRES spi_flash bootloader_support)

# Suppress strict null-pointer warnings from GCC 15 in IDF v6.0
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error=nonnull)
