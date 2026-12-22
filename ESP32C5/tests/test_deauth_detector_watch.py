"""Host contract for the retained legacy deauth_detector.

The harness extracts production functions and stubs ESP-IDF calls.
It does not build firmware or use a radio.
"""

from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def wsl_path(path):
    path = Path(path).resolve()
    return (f"/mnt/{path.drive.rstrip(':').lower()}/"
            f"{path.relative_to(path.anchor).as_posix()}")


def function(source, name):
    masked = re.sub(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*.*?\*/|//[^\n]*',
        lambda match: " " * len(match.group()),
        source,
        flags=re.S,
    )
    match = re.search(r"\b" + name + r"\s*\([^;{}]*\)\s*\{", masked)
    if not match:
        raise ValueError(name)
    start = source.rfind("\n", 0, match.start()) + 1
    end, depth = match.end(), 1
    while depth:
        depth += (masked[end] == "{") - (masked[end] == "}")
        end += 1
    return source[start:end]


HARNESS_PREFIX = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "csa_detector_core.h"
#include "deauth_defence_runtime.h"
#include "deauth_defence_cli.h"
#include "pmkid_probe_detector.h"
#include "janos_radio_lease.h"
#include "wifi_security_runtime.h"
#if defined(__has_include)
#if __has_include("deauth_target_core.h")
#include "deauth_target_core.h"
#endif
#endif

#define MAX_AP_CNT 64
static char logged[8192];
static size_t logged_size;
static bool mutate_on_monitoring_log, pending_scan_mutation, scan_mutex_locked;
static bool saw_scan_mutation;
static void replace_scan_record(void);
static void test_log(const char *format, ...) {
    if (logged_size >= sizeof(logged) - 2) return;
    size_t line_start = logged_size;
    va_list args;
    va_start(args, format);
    int written = vsnprintf(logged + logged_size, sizeof(logged) - logged_size,
                            format, args);
    va_end(args);
    if (written < 0) return;
    if ((size_t)written >= sizeof(logged) - logged_size) {
        logged_size = sizeof(logged) - 1;
        return;
    }
    logged_size += (size_t)written;
    logged[logged_size++] = '\n';
    logged[logged_size] = '\0';
    if (mutate_on_monitoring_log &&
        !strncmp(logged + line_start, "Monitoring ", 11)) {
        mutate_on_monitoring_log = false;
        if (scan_mutex_locked) pending_scan_mutation = true;
        else replace_scan_record();
    }
}
#define MY_LOG_INFO(tag, ...) test_log(__VA_ARGS__)
#define WIFI_PROMIS_FILTER_MASK_MGMT 1
#define WIFI_SECOND_CHAN_NONE 0
#define WIFI_IF_STA 0
#define ESP_OK 0
#define ESP_ERR_INVALID_STATE 5
#define WIFI_SCAN_TYPE_ACTIVE 1
#define pdPASS 1
#define pdTRUE 1
#define pdMS_TO_TICKS(ms) (ms)
#define portMAX_DELAY 0xffffffffu
#define TAG "test"
#define MALLOC_CAP_SPIRAM 1U
#define MALLOC_CAP_8BIT 2U
typedef int esp_err_t;
typedef int BaseType_t;
typedef int TaskHandle_t;
typedef int wifi_second_chan_t;
typedef void *SemaphoreHandle_t;
typedef int portMUX_TYPE;
#define portMUX_INITIALIZER_UNLOCKED 0
#define portENTER_CRITICAL(lock) ((void)(lock))
#define portEXIT_CRITICAL(lock) ((void)(lock))
static unsigned context_allocations, context_frees, context_wipes;
static void *live_context;
static size_t live_context_size;
static unsigned verified_full_context_wipes;
static void *heap_caps_calloc(size_t count, size_t size, unsigned caps)
    {assert(caps == (MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
     void *memory = calloc(count, size); assert(memory && !live_context);
     live_context = memory; live_context_size = count * size;
     ++context_allocations; return memory;}
static void heap_caps_free(void *memory)
    {assert(memory && memory == live_context);
     const uint8_t *bytes = memory;
     for (size_t i = 0; i < live_context_size; ++i) assert(bytes[i] == 0U);
     ++verified_full_context_wipes;
     live_context = NULL; live_context_size = 0U;
     ++context_frees; free(memory);}
typedef enum { WIFI_PKT_MGMT, WIFI_PKT_DATA } wifi_promiscuous_pkt_type_t;
typedef struct {
    struct { unsigned sig_len, dump_len, rx_state; int8_t rssi; uint8_t channel; } rx_ctrl;
    uint8_t payload[256];
} wifi_promiscuous_pkt_t;
typedef struct { int filter_mask; } wifi_promiscuous_filter_t;
typedef struct {
    uint8_t *ssid;
    uint8_t *bssid;
    uint8_t channel;
    bool show_hidden;
    int scan_type;
    struct {
        struct { uint32_t min, max; } active;
        uint32_t passive;
    } scan_time;
    uint8_t home_chan_dwell_time;
} wifi_scan_config_t;
enum { WIFI_AUTH_OPEN = 0, WIFI_AUTH_WPA2_PSK = 3 };
enum { WIFI_CIPHER_TYPE_NONE = 0, WIFI_CIPHER_TYPE_CCMP = 4 };
typedef struct {
    uint8_t bssid[6], ssid[33];
    int primary, authmode, pairwise_cipher;
} wifi_ap_record_t;

static wifi_ap_record_t g_scan_results[MAX_AP_CNT];
static unsigned g_scan_count;
static bool g_scan_done, g_scan_in_progress, operation_stop_requested;
static bool background_scan_fails;
static bool g_scan_records_valid = true;
static SemaphoreHandle_t g_scan_results_mutex = (void *)1;
static bool sniffer_active, sniffer_dog_active, deauth_detector_active;
static bool detector_accepting;
static deauth_defence_runtime_t detector_defence_runtime;
static int deauth_detector_current_channel, deauth_detector_channel_index;
static int64_t deauth_detector_last_channel_hop;
static TaskHandle_t deauth_detector_task_handle;
static int dual_band_channels[] = {1, 6, 11, 36, 40, 44};
static const int dual_band_channels_count =
    sizeof(dual_band_channels) / sizeof(dual_band_channels[0]);
static const int sniffer_channel_hop_delay_ms = 250;
static int g_scan_min_channel_time = 100, g_scan_max_channel_time = 200;
static int receiver_setup_calls, scan_calls;
static bool receiver_enabled, receiver_callback_installed;
static bool fail_channel_tune, inject_event_during_start;
static bool corrupt_lease_during_start;
static int task_result = pdPASS;
static int channel_tune_calls, last_successful_channel;
static int channel_tune_history[64];
static int64_t clock_us = 2000000;
static unsigned threat_events;
static janos_radio_lease_t janos_radio_lease;
static unsigned raw_tx_calls;
static size_t raw_tx_lengths[8];
static unsigned detector_notifications;
static unsigned profile_radio_enter_calls, profile_radio_leave_calls;
static bool profile_active;
static bool profile_scan_reserved;
static unsigned profile_scan_packed, profile_scan_epoch;
static bool profile_reserve_retained_failure;
static bool profile_start_retained_uncertain;
static unsigned profile_stop_failures_remaining;
static unsigned profile_abort_failures_remaining;
static bool expect_defence_stop_latched;
static uint32_t profile_generation;
static wifi_security_session_config_t profile_config;
static uint8_t profile_requested_channels[64];
static size_t profile_requested_channel_count;
static unsigned targeted_scan_calls, targeted_scan_get_calls;
static bool targeted_scan_has_result, targeted_scan_start_fails;
static uint8_t targeted_scan_requested_bssid[6];
static uint8_t targeted_scan_requested_channel;
static bool targeted_scan_requested_show_hidden;
static int targeted_scan_requested_type;
static uint32_t targeted_scan_requested_min_ms, targeted_scan_requested_max_ms;
static wifi_ap_record_t targeted_scan_result;
#define LED_STATUS_EVENT_THREAT 1
static void led_status_notify_event(int event)
    {(void)event; ++threat_events;}
static void deauth_detector_process_events(void);
static void deauth_detector_promiscuous_callback(
    void *buf, wifi_promiscuous_pkt_type_t type);


static void replace_scan_record(void) {
    memcpy(g_scan_results[0].bssid, g_scan_results[2].bssid, 6);
    strcpy((char *)g_scan_results[0].ssid, "Changed");
    g_scan_results[0].primary = 11;
    saw_scan_mutation = true;
}
static BaseType_t xSemaphoreTake(SemaphoreHandle_t mutex, unsigned timeout)
    {(void)mutex; (void)timeout; assert(!scan_mutex_locked);
     scan_mutex_locked = true; return pdTRUE;}
static BaseType_t xSemaphoreGive(SemaphoreHandle_t mutex)
    {(void)mutex; assert(scan_mutex_locked); scan_mutex_locked = false;
     if (pending_scan_mutation) {
         pending_scan_mutation = false;
         replace_scan_record();
     }
     return pdTRUE;}

static void oled_display_update_full(const char *a, const char *b,
                                     const char *c, const char *d)
    {(void)a; (void)b; (void)c; (void)d;}
static void log_memory_info(const char *text) {(void)text;}
static bool ensure_wifi_mode(void) {return true;}
static void vTaskDelay(int ms)
    {(void)ms; if (!deauth_detector_active) deauth_detector_task_handle = 0;}
static int64_t esp_timer_get_time(void) {return clock_us;}
static const char *esp_err_to_name(int err) {(void)err; return "fixture";}
static esp_err_t start_background_scan(int min, int max)
    {(void)min; (void)max; ++scan_calls; g_scan_done = true;
     g_scan_in_progress = false;
     return background_scan_fails ? ESP_ERR_INVALID_STATE : ESP_OK;}
static void esp_wifi_scan_stop(void) {}
static esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *filter)
    {(void)filter; ++receiver_setup_calls; return ESP_OK;}
static esp_err_t esp_wifi_set_promiscuous_rx_cb(
    void (*callback)(void *, wifi_promiscuous_pkt_type_t))
    {receiver_callback_installed = callback != NULL;
     ++receiver_setup_calls; return ESP_OK;}
static esp_err_t esp_wifi_set_promiscuous(bool enabled)
    {receiver_enabled = enabled; ++receiver_setup_calls; return ESP_OK;}
static esp_err_t esp_wifi_set_channel(int channel, int secondary)
    {assert(secondary == WIFI_SECOND_CHAN_NONE);
     assert(channel_tune_calls < (int)(sizeof(channel_tune_history) /
                                       sizeof(channel_tune_history[0])));
     channel_tune_history[channel_tune_calls++] = channel;
     if (fail_channel_tune) return ESP_ERR_INVALID_STATE;
     last_successful_channel = channel;
     return ESP_OK;}
static esp_err_t esp_wifi_scan_start(const wifi_scan_config_t *config,
                                     bool block)
    {assert(config && block && config->bssid);
     ++targeted_scan_calls;
     memcpy(targeted_scan_requested_bssid, config->bssid, 6);
     targeted_scan_requested_channel = config->channel;
     targeted_scan_requested_show_hidden = config->show_hidden;
     targeted_scan_requested_type = config->scan_type;
     targeted_scan_requested_min_ms = config->scan_time.active.min;
     targeted_scan_requested_max_ms = config->scan_time.active.max;
     return targeted_scan_start_fails ? ESP_ERR_INVALID_STATE : ESP_OK;}
static esp_err_t esp_wifi_scan_get_ap_records(uint16_t *count,
                                              wifi_ap_record_t *records)
    {assert(count && records); ++targeted_scan_get_calls;
     if (!targeted_scan_has_result) {*count = 0; return ESP_OK;}
     assert(*count >= 1); records[0] = targeted_scan_result; *count = 1;
     return ESP_OK;}
static esp_err_t esp_wifi_get_channel(uint8_t *primary, int *secondary)
    {*primary = 11; *secondary = WIFI_SECOND_CHAN_NONE; return ESP_OK;}
static esp_err_t esp_wifi_80211_tx(int interface, const void *frame,
                                  int length, bool en_sys_seq)
    {(void)interface; (void)frame; assert(en_sys_seq); assert(raw_tx_calls < 8);
     raw_tx_lengths[raw_tx_calls++] = (size_t)length; return ESP_OK;}
static void esp_fill_random(void *out, size_t length)
    {static uint8_t seed = 1; uint8_t *bytes = out;
     for (size_t i = 0; i < length; ++i) bytes[i] = seed++;}
static void xTaskNotifyGive(TaskHandle_t handle)
    {(void)handle; ++detector_notifications;}
static void security_notify(void *context)
    {(void)context; ++detector_notifications;}
static bool zig_recon_radio_busy(char *reason, size_t reason_len)
    {(void)reason; (void)reason_len; return false;}
static void deauth_detector_task(void *arg) {(void)arg;}
static int xTaskCreate(void (*run)(void *), const char *name, int stack,
                       void *arg, int priority, TaskHandle_t *handle)
    {(void)run; (void)name; (void)stack; (void)arg; (void)priority;
     if (inject_event_during_start) {
         wifi_promiscuous_pkt_t packet = {0};
         const uint8_t bssid[6] = {0x02, 0, 0, 0, 0, 1};
         const uint8_t tx[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
         memset(packet.payload + 4, 0xFF, 6);
         memcpy(packet.payload + 10, tx, 6);
         memcpy(packet.payload + 16, bssid, 6);
         packet.payload[0] = 0xc0;
         packet.payload[24] = 7;
         packet.rx_ctrl.sig_len = 30;
         packet.rx_ctrl.dump_len = 26;
         packet.rx_ctrl.channel = 2;
         packet.rx_ctrl.rssi = -40;
         size_t previous_log_size = logged_size;
         deauth_detector_promiscuous_callback(&packet, WIFI_PKT_MGMT);
         assert(logged_size == previous_log_size); /* callback never logs */
         deauth_detector_process_events();
         assert(logged_size == previous_log_size); /* startup output gate */
     }
     if (task_result != pdPASS) return task_result;
     *handle = 1;
     if (corrupt_lease_during_start) {
         atomic_store(&janos_radio_lease.state,
                      JANOS_RADIO_LEASE_QUARANTINED);
     }
     return pdPASS;}

"""

HARNESS_SCENARIOS = r"""
static void send_deauth(const uint8_t bssid[6], uint8_t channel);
static void stop_fixture(void);
static const uint8_t AP_A[6] = {0x02, 0, 0, 0, 0, 1};
static const uint8_t AP_B[6] = {0x02, 0, 0, 0, 0, 2};
static const uint8_t AP_C[6] = {0x02, 0, 0, 0, 0, 3};
static const uint8_t AP_D[6] = {0x02, 0, 0, 0, 0, 4};
static const uint8_t AP_E[6] = {0x02, 0, 0, 0, 0, 5};
static const uint8_t AP_F[6] = {0x02, 0, 0, 0, 0, 6};


static void scan_fixture(void) {
    janos_radio_lease_init(&janos_radio_lease);
    g_scan_done = true;
    g_scan_in_progress = false;
    g_scan_records_valid = true;
    g_scan_count = 3;
    memcpy(g_scan_results[0].bssid, AP_A, 6);
    memcpy(g_scan_results[1].bssid, AP_B, 6);
    memcpy(g_scan_results[2].bssid, AP_C, 6);
    strcpy((char *)g_scan_results[0].ssid, "Office");
    strcpy((char *)g_scan_results[1].ssid, "Office");
    strcpy((char *)g_scan_results[2].ssid, "Guest");
    g_scan_results[0].primary = 6;
    g_scan_results[1].primary = 6;
    g_scan_results[2].primary = 11;
    g_scan_results[0].authmode = WIFI_AUTH_WPA2_PSK;
    g_scan_results[0].pairwise_cipher = WIFI_CIPHER_TYPE_CCMP;
}

static void send_csa(const uint8_t bssid[6], uint8_t channel) {
    wifi_promiscuous_pkt_t packet = {0};
    packet.rx_ctrl.sig_len = packet.rx_ctrl.dump_len = 51;
    packet.rx_ctrl.channel = channel;
    packet.rx_ctrl.rssi = -51;
    packet.payload[0] = 0x80;
    memcpy(packet.payload + 10, "\x02\x11\x22\x33\x44\x55", 6);
    memcpy(packet.payload + 16, bssid, 6);
    memcpy(packet.payload + 36, "\x00\x04" "Test" "\x25\x03\x01\x0b\x03", 11);
    deauth_detector_promiscuous_callback(&packet, WIFI_PKT_MGMT);
}

static void clear_logged(void) {
    logged[0] = '\0';
    logged_size = 0;
}

static int count_lines_starting(const char *prefix) {
    int count = 0;
    size_t length = strlen(prefix);
    const char *line = logged;
    while (*line) {
        if (!strncmp(line, prefix, length)) ++count;
        const char *end = strchr(line, '\n');
        line = end ? end + 1 : line + strlen(line);
    }
    return count;
}

static const char *first_line_starting(const char *prefix) {
    size_t length = strlen(prefix);
    const char *line = logged;
    while (*line) {
        if (!strncmp(line, prefix, length)) return line;
        const char *end = strchr(line, '\n');
        line = end ? end + 1 : line + strlen(line);
    }
    return NULL;
}

static bool line_contains(const char *start, const char *end, const char *text) {
    const char *found = strstr(start, text);
    return found && found < end;
}

static bool watch_status_has(int count, const char *bssid) {
    char count_field[32];
    snprintf(count_field, sizeof(count_field), "count=%d", count);
    const char *line = logged;
    while (*line) {
        const char *end = strchr(line, '\n');
        if (!end) end = line + strlen(line);
        if (!strncmp(line, "[DETECTOR_WATCH] ", 17) &&
            line_contains(line, end, count_field) &&
            line_contains(line, end, bssid) &&
            (size_t)(end - line) < 160) return true;
        line = *end ? end + 1 : end;
    }
    return false;
}

static int used_csa_rate_slots(void) {
    int used = 0;
    for (size_t i = 0; i < CSA_RATE_SLOTS; ++i)
        if (detector_csa_rate.slots[i].used) ++used;
    return used;
}

static void one_target(void) {
    char *args[] = {"deauth_detector", "--only", "1"};
    assert(cmd_deauth_detector(3, args) == 0);
    assert(scan_calls == 0 && receiver_enabled);
    assert(watch_status_has(1, "02:00:00:00:00:01"));
    assert(!strstr(logged, "\n[DEAUTH]") && !strstr(logged, "\n[CSA]"));
    assert(deauth_detector_selected_mode && deauth_detector_selected_channels_count == 1);
    assert(deauth_detector_selected_channels[0] == 6);
    send_deauth(AP_B, 6);
    send_csa(AP_B, 6);
    assert(detector_event_count == 0 && detector_dropped == 0);
    assert(used_csa_rate_slots() == 0 && detector_csa_rate.capacity_dropped == 0);
    send_deauth(AP_A, 6);
    send_csa(AP_A, 6);
    assert(detector_event_count == 2);
    assert(used_csa_rate_slots() == 1);
    assert(!memcmp(detector_events[0].observation.bssid, AP_A, 6));
    assert(!memcmp(detector_events[1].observation.bssid, AP_A, 6));
    assert(!detector_events[0].is_csa && detector_events[1].is_csa);
}

static void multiple_targets(void) {
    char *args[] = {"deauth_detector", "--only", "1", "3"};
    assert(cmd_deauth_detector(4, args) == 0);
    assert(scan_calls == 0 && receiver_enabled);
    assert(watch_status_has(2, "02:00:00:00:00:01"));
    assert(watch_status_has(2, "02:00:00:00:00:03"));
    assert(deauth_detector_selected_mode && deauth_detector_selected_channels_count == 2);
    assert(deauth_detector_selected_channels[0] == 6);
    assert(deauth_detector_selected_channels[1] == 11);
    send_deauth(AP_A, 6);
    send_deauth(AP_B, 6);
    send_deauth(AP_C, 11);
    assert(detector_event_count == 2);
    assert(!memcmp(detector_events[0].observation.bssid, AP_A, 6));
    assert(!memcmp(detector_events[1].observation.bssid, AP_C, 6));
}

static void invalid_requests(void) {
    char *missing[] = {"deauth_detector", "--only"};
    char *partial[] = {"deauth_detector", "--only", "1x"};
    char *mixed[] = {"deauth_detector", "--only", "1", "999"};
    char *zero[] = {"deauth_detector", "--only", "0"};
    struct { int count; char **args; } invalid[] = {
        {2, missing}, {3, partial}, {4, mixed}, {3, zero},
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        assert(cmd_deauth_detector(invalid[i].count, invalid[i].args) == 1);
        assert(!deauth_detector_active && !receiver_enabled);
        assert(receiver_setup_calls == 0 && !deauth_detector_task_handle);
    }
    g_scan_done = false;
    assert(cmd_deauth_detector(3, partial) == 1);
    assert(!deauth_detector_active && !receiver_enabled && !receiver_setup_calls);
    g_scan_done = true;
    g_scan_in_progress = true;
    char *valid[] = {"deauth_detector", "--only", "1"};
    assert(cmd_deauth_detector(3, valid) == 1);
    assert(!deauth_detector_active && !receiver_enabled && !receiver_setup_calls);
    assert(scan_calls == 0);
}

static void legacy_indices(void) {
    char *args[] = {"deauth_detector", "1"};
    assert(cmd_deauth_detector(2, args) == 0);
    assert(strstr(logged,
        "Deauth Detector started - monitoring selected channels for deauth frames...\n"));
    assert(strstr(logged,
        "Output: [DEAUTH] CH: <ch> | AP: <name> (<bssid>) | RSSI: <rssi>\n"));
    assert(deauth_detector_selected_mode && deauth_detector_selected_channels_count == 1);
    send_deauth(AP_B, 6); /* same channel, different BSSID remains visible */
    assert(detector_event_count == 1);
    assert(!memcmp(detector_events[0].observation.bssid, AP_B, 6));
}

static void restart_unfiltered(void) {
    char *targeted[] = {"deauth_detector", "--only", "1"};
    char *all[] = {"deauth_detector"};
    assert(cmd_deauth_detector(3, targeted) == 0);
    send_deauth(AP_B, 6);
    assert(detector_event_count == 0);
    stop_fixture();
    assert(cmd_deauth_detector(1, all) == 0);
    assert(strstr(logged,
        "Deauth Detector started - scanning all channels for deauth frames...\n"));
    assert(scan_calls == 1 && !deauth_detector_selected_mode);
    send_deauth(AP_B, 6);
    assert(detector_event_count == 1);
}

static void invalid_scan_records(void) {
    char *args[] = {"deauth_detector", "--only", "1"};
    g_scan_records_valid = false; /* scan finished, record fetch failed */
    assert(g_scan_done && g_scan_count == 3 && !g_scan_in_progress);
    assert(cmd_deauth_detector(3, args) == 1);
    assert(!deauth_detector_active && !receiver_enabled);
    assert(receiver_setup_calls == 0 && !deauth_detector_task_handle);
}

static void replaced_scan_same_count(void) {
    char *args[] = {"deauth_detector", "--only", "1"};
    mutate_on_monitoring_log = true;
    assert(cmd_deauth_detector(3, args) == 0);
    assert(saw_scan_mutation && g_scan_count == 3 && receiver_enabled);
    /* Index 1 was Office on channel 6 at selection time. The later live
       replacement must not mix its BSSID/channel with another cache image. */
    assert(strstr(logged,
        "[DETECTOR_WATCH] count=1 ap=1/1 CH=6 BSSID=02:00:00:00:00:01 SSID=Office"));
    assert(detector_cache_count == 3);
    assert(!memcmp(detector_cache[0].bssid, AP_A, 6));
    assert(detector_cache[0].channel == 6);
    assert(!strcmp(detector_cache[0].ssid, "Office"));
    send_deauth(AP_A, 6);
    assert(detector_event_count == 1);
    deauth_detector_process_events();
    assert(strstr(logged,
        "[DEAUTH] CH: 6 | AP: Office (02:00:00:00:00:01) | RSSI: -50\n"));
}

static void mixed_or_misspelled_options(void) {
    char *mixed[] = {"deauth_detector", "1", "--only", "2"};
    char *misspelled[] = {"deauth_detector", "--onl", "1"};
    assert(cmd_deauth_detector(4, mixed) == 1);
    assert(!deauth_detector_active && !receiver_enabled && !receiver_setup_calls);
    assert(cmd_deauth_detector(3, misspelled) == 1);
    assert(!deauth_detector_active && !receiver_enabled && !receiver_setup_calls);
    assert(scan_calls == 0);
}

static void legacy_missing_scan_message(void) {
    char *args[] = {"deauth_detector", "1"};
    g_scan_done = false;
    assert(cmd_deauth_detector(2, args) == 1);
    assert(strstr(logged,
        "No scan results available. Run 'scan_networks' first.\n"));
    assert(!receiver_enabled && !receiver_setup_calls);
}

static void legacy_exact_output(void) {
    char *all[] = {"deauth_detector"};
    char *selected[] = {"deauth_detector", "1", "3"};
    char *only[] = {"deauth_detector", "--only", "1", "3"};
    struct { int count; char **args; bool watch; } modes[] = {
        {1, all, false}, {3, selected, false}, {4, only, true},
    };
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
        clear_logged();
        assert(cmd_deauth_detector(modes[i].count, modes[i].args) == 0);
        if (modes[i].watch) {
            send_deauth(AP_B, 6);
            assert(detector_event_count == 0);
            send_deauth(AP_A, 6);
        } else send_deauth(AP_B, 6);
        size_t before_process = logged_size;
        assert(count_lines_starting("[DEAUTH] CH: ") == 0);
        deauth_detector_process_events();
        assert(logged_size > before_process);
        assert(count_lines_starting("[DEAUTH] CH: ") == 1);
        assert(count_lines_starting("[DEAUTH_V2] ") == 0);
        assert(count_lines_starting("[DETECTOR_INFO] format=deauth_v2") == 0);
        const char *expected = modes[i].watch
            ? "[DEAUTH] CH: 6 | AP: Office (02:00:00:00:00:01) | RSSI: -50\n"
            : "[DEAUTH] CH: 6 | AP: Office (02:00:00:00:00:02) | RSSI: -50\n";
        const char *line = first_line_starting("[DEAUTH] CH: ");
        assert(line && !strncmp(line, expected, strlen(expected)));
        stop_fixture();
    }
}

static void legacy_ssid_is_captured_at_receive(void) {
    char *args[] = {"deauth_detector"};
    assert(cmd_deauth_detector(1, args) == 0);
    send_deauth(AP_A, 6);
    assert(detector_event_count == 1);
    strcpy(detector_cache[0].ssid, "Renamed");
    deauth_detector_process_events();
    assert(strstr(logged,
        "[DEAUTH] CH: 6 | AP: Office (02:00:00:00:00:01) | RSSI: -50\n"));
    assert(!strstr(logged, "[DEAUTH] CH: 6 | AP: Renamed"));
}

static void legacy_rejects_v2_flag(void) {
    char *args[] = {"deauth_detector", "--details"};
    assert(cmd_deauth_detector(2, args) == 1);
    assert(!deauth_detector_active && !receiver_enabled && !receiver_setup_calls);
    assert(count_lines_starting("[DETECTOR_INFO] format=deauth_v2") == 0);
}

static void send_deauth(const uint8_t bssid[6], uint8_t channel) {
    wifi_promiscuous_pkt_t packet = {0};
    packet.rx_ctrl.sig_len = packet.rx_ctrl.dump_len = 30;
    packet.rx_ctrl.channel = channel;
    packet.rx_ctrl.rssi = -50;
    packet.payload[0] = 0xc0;
    memcpy(packet.payload + 16, bssid, 6);
    deauth_detector_promiscuous_callback(&packet, WIFI_PKT_MGMT);
}
static void stop_fixture(void) {
    deauth_detector_active = false;
    deauth_detector_task_handle = 0;
    deauth_detector_close_events();
    receiver_enabled = false;
    receiver_setup_calls = 0;
}

int main(int argc, char **argv) { assert(argc == 2); scan_fixture();
if (!strcmp(argv[1], "one")) { one_target(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "multi")) { multiple_targets(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "invalid")) { invalid_requests(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "legacy")) { legacy_indices(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "restart")) { restart_unfiltered(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "records")) { invalid_scan_records(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "replace")) { replaced_scan_same_count(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "options")) { mixed_or_misspelled_options(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "legacy-message")) { legacy_missing_scan_message(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "legacy-exact")) { legacy_exact_output(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "legacy-snapshot")) { legacy_ssid_is_captured_at_receive(); puts("watch PASS"); return 0; }
if (!strcmp(argv[1], "legacy-v2-flag")) { legacy_rejects_v2_flag(); puts("watch PASS"); return 0; }
return 2; }
"""


class DeauthDetectorWatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (ROOT / "main/main.c").read_text(encoding="utf-8")
        begin = source.index("// Detector event pipeline (fixed storage")
        end = source.index("// Wardrive task", begin)
        code = HARNESS_PREFIX + source[begin:end]
        for name in (
            "detector_ssid_lookup_locked", "deauth_detector_reset_events",
            "deauth_detector_close_events", "deauth_detector_process_events",
            "deauth_detector_channel_hop", "deauth_detector_capture_packet",
            "cmd_deauth_detector", "deauth_detector_promiscuous_callback",
        ):
            code += "\n" + function(source, name)
        code += HARNESS_SCENARIOS
        cls.temporary = tempfile.TemporaryDirectory(prefix="janos-deauth-watch-")
        cls.addClassCleanup(cls.temporary.cleanup)
        directory = Path(cls.temporary.name)
        harness = directory / "watch.c"
        cls.binary = directory / "watch"
        harness.write_text(code, encoding="utf-8")
        files = [harness, ROOT / "main/csa_detector_core.c",
                 ROOT / "main/deauth_defence_cli.c",
                 ROOT / "main/deauth_target_core.c",
                 ROOT / "components/janos_wps/janos_radio_lease.c"]
        compiler = next((shutil.which(name) for name in
                         (os.environ.get("CC", ""), "cc", "gcc", "clang")
                         if name and shutil.which(name)), None)
        flags = ["-std=gnu11", "-Wall", "-Wextra", "-Wno-unused-function",
                 "-Wno-unused-variable"]
        if os.environ.get("JANOS_TEST_SANITIZERS"):
            flags += ["-fsanitize=address,undefined",
                      "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
        if compiler:
            command = [compiler, *flags, "-I", str(ROOT / "main"),
                       "-I", str(ROOT / "components/janos_wps/include"),
                       *map(str, files), "-o", str(cls.binary)]
            cls.run_prefix = [str(cls.binary)]
        else:
            if not shutil.which("wsl.exe"):
                raise AssertionError("host C compiler required (native or WSL)")
            command = ["wsl.exe", "cc", *flags, "-I", wsl_path(ROOT / "main"),
                       "-I", wsl_path(ROOT / "components/janos_wps/include"),
                       *map(wsl_path, files), "-o", wsl_path(cls.binary)]
            cls.run_prefix = ["wsl.exe", wsl_path(cls.binary)]
        build = subprocess.run(command, capture_output=True, text=True)
        if build.returncode:
            raise AssertionError(build.stdout + build.stderr)

    def check_scenario(self, name):
        result = subprocess.run([*self.run_prefix, name], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "watch PASS\n")

    def test_registration(self):
        source = (ROOT / "main/main.c").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r'\.command\s*=\s*"deauth_detector"', source)), 1)
        self.assertNotIn('.command = "deauth_detector_v2"', source)
        self.assertNotIn("[DEAUTH_V2]", source)
        self.assertNotIn("[DEAUTH_FORENSIC/1]", source)

    def test_one(self):
        self.check_scenario("one")

    def test_multi(self):
        self.check_scenario("multi")

    def test_invalid(self):
        self.check_scenario("invalid")

    def test_legacy(self):
        self.check_scenario("legacy")

    def test_restart(self):
        self.check_scenario("restart")

    def test_records(self):
        self.check_scenario("records")

    def test_replace(self):
        self.check_scenario("replace")

    def test_options(self):
        self.check_scenario("options")

    def test_legacy_message(self):
        self.check_scenario("legacy-message")

    def test_legacy_exact(self):
        self.check_scenario("legacy-exact")

    def test_legacy_snapshot(self):
        self.check_scenario("legacy-snapshot")

    def test_legacy_v2_flag(self):
        self.check_scenario("legacy-v2-flag")

if __name__ == "__main__":
    unittest.main()
