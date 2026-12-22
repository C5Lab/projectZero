/* SPDX-FileCopyrightText: 2026 JanOS contributors */
/* SPDX-License-Identifier: Apache-2.0 */
#include "defense.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "deauth_target_core.h"
#include "defense_decoy.h"

/* Unified passive defense session on wifi_security_runtime. One session, one
 * worker, one promiscuous callback, one flat alert printer. Lifecycle shape
 * follows wps_guard.c (epoch + cleanup attempt + validate/wipe/uncertainty)
 * so it reuses the same proven radio-lease guarantees. */

#define DEFENSE_MAX_HOP_CHANNELS 64U

typedef struct {
    defense_runtime_hooks_t runtime;
    defense_output_hooks_t output;
    defense_core_t *core; /* Caller-owned PSRAM storage, bound at init. */
    defense_status_t last_status;

    defense_target_t *targets;
    size_t target_count;
    size_t allocation_count;

    /* --only filter. Empty means "all BSSIDs". */
    deauth_target_filter_t filter;
    bool only;
    bool active; /* --active: opt-in for the bounded PMKID-M1 decoy. */

    /* Channel hop manager. */
    uint8_t hop_channels[DEFENSE_MAX_HOP_CHANNELS];
    size_t hop_count;
    size_t hop_index;
    uint64_t hop_last_us;
    uint8_t current_channel;
    uint32_t tune_failures;
    defense_csa_state_t csa;
    defense_pmkid_state_t pmkid;
    defense_decoy_state_t decoy;

    uint32_t report_sequence;
    uint32_t runtime_baseline_generation;
    uint64_t next_epoch;
    uint64_t active_epoch;
    uint64_t next_cleanup_attempt;
    uint64_t active_cleanup_attempt;
    uint32_t cleanup_attempt_participants;

    bool initialized;
    bool starting;
    bool runtime_start_committed;
    bool running;
    bool stopping;
    bool cancel_requested;
    bool output_failed;
} defense_state_t;

static defense_state_t def;

static void enter(void) { def.runtime.enter(def.runtime.context); }
static void leave(void) { def.runtime.leave(def.runtime.context); }

static void increment(uint32_t *value)
{
    if (*value != UINT32_MAX) ++*value;
}

static void secure_zero(void *memory, size_t size)
{
    volatile uint8_t *bytes = memory;
    while (bytes && size-- != 0U) *bytes++ = 0U;
}

static bool context_live_locked(void)
{
    return def.targets != NULL || def.starting || def.running || def.stopping;
}

/* Cleanup-attempt join, identical discipline to wps_guard. */
static uint64_t join_cleanup_attempt_locked(void)
{
    if (def.active_cleanup_attempt == 0U) {
        ++def.next_cleanup_attempt;
        if (def.next_cleanup_attempt == 0U) ++def.next_cleanup_attempt;
        def.active_cleanup_attempt = def.next_cleanup_attempt;
        def.cleanup_attempt_participants = 0U;
    }
    increment(&def.cleanup_attempt_participants);
    return def.active_cleanup_attempt;
}

static void leave_cleanup_attempt(uint64_t attempt)
{
    if (attempt == 0U) return;
    enter();
    if (def.active_cleanup_attempt == attempt &&
        def.cleanup_attempt_participants != 0U) {
        --def.cleanup_attempt_participants;
        if (def.cleanup_attempt_participants == 0U)
            def.active_cleanup_attempt = 0U;
    }
    leave();
}

static void merge_runtime_status_locked(defense_status_t *status)
{
    wifi_security_runtime_status_t runtime = {0};
    def.runtime.status_snapshot(def.runtime.context, &runtime);
    if (runtime.module == WIFI_SECURITY_MODULE_DEFENSE &&
        runtime.generation != def.runtime_baseline_generation) {
        uint32_t drops = runtime.dropped_pool;
        if (UINT32_MAX - drops < runtime.dropped_queue) drops = UINT32_MAX;
        else drops += runtime.dropped_queue;
        status->rx_drops = drops;
    }
}

static void status_locked(defense_status_t *status)
{
    if (def.targets != NULL || def.starting || def.running) {
        defense_core_get_status(def.core, status);
        merge_runtime_status_locked(status);
    } else {
        *status = def.last_status;
    }
    status->running = def.running;
    status->stopping = def.stopping;
    if (def.targets != NULL) {
        status->hop_channels = (uint8_t)def.hop_count;
        status->dwell_ms = (uint32_t)(DEFENSE_HOP_DWELL_US / 1000U);
        status->current_channel = def.current_channel;
        status->tune_failures = def.tune_failures;
    }
}

static void record_output_failure(void)
{
    enter();
    if (def.targets != NULL || def.starting || def.running)
        increment(&def.core->status.output_failures);
    else
        increment(&def.last_status.output_failures);
    def.output_failed = true;
    if (context_live_locked()) def.stopping = true;
    leave();
}

static bool publish(const char *line, size_t length)
{
    if (line == NULL || length == 0U) {
        record_output_failure();
        return false;
    }
    if (!def.output.enter(def.output.context, DEFENSE_OUTPUT_TIMEOUT_MS)) {
        record_output_failure();
        return false;
    }
    bool written = def.output.write(def.output.context, line, length);
    if (!written) record_output_failure();
    def.output.complete(def.output.context, written);
    def.output.leave(def.output.context);
    return written;
}

static bool publish_alert(const defense_alert_t *alert)
{
    char line[DEFENSE_LINE_MAX];
    int length = defense_format_line(line, sizeof(line), alert);
    if (length <= 0) return true; /* Unformattable: drop silently, not a sink failure. */
    return publish(line, (size_t)length);
}

static bool publish_terminal(const char *outcome)
{
    char line[DEFENSE_LINE_MAX];
    int length = snprintf(line, sizeof(line), "[DEFENSE] STOPPED OUTCOME=%s\r\n",
                          outcome);
    return length > 0 && (size_t)length < sizeof(line) &&
           publish(line, (size_t)length);
}

static bool publish_decoy_attempt(const defense_decoy_request_t *request,
                                  bool accepted)
{
    char line[DEFENSE_LINE_MAX];
    int length = snprintf(line, sizeof(line),
        "[DEFENSE] ACTION TYPE=decoy_pmkid_m1 "
        "BSSID=%02X:%02X:%02X:%02X:%02X:%02X CH=%u OUTCOME=%s\r\n",
        request->bssid[0], request->bssid[1], request->bssid[2],
        request->bssid[3], request->bssid[4], request->bssid[5],
        (unsigned)request->channel,
        accepted ? "tx_accepted" : "tx_failed");
    return length > 0 && (size_t)length < sizeof(line) &&
           publish(line, (size_t)length);
}

static const char *result_outcome(wifi_security_session_result_t result,
                                  bool stopping)
{
    switch (result) {
    case WIFI_SECURITY_SESSION_OK: return "ok";
    case WIFI_SECURITY_SESSION_BUSY: return stopping ? "timeout" : "busy";
    case WIFI_SECURITY_SESSION_BASELINE_BUSY: return "busy";
    case WIFI_SECURITY_SESSION_CANCELLED:
    case WIFI_SECURITY_SESSION_JOIN_TIMEOUT: return "timeout";
    case WIFI_SECURITY_SESSION_CHANNEL_FAILED:
    case WIFI_SECURITY_SESSION_RESTORE_FAILED:
    case WIFI_SECURITY_SESSION_CLEANUP_FAILED:
    case WIFI_SECURITY_SESSION_FILTER_SNAPSHOT_FAILED:
    case WIFI_SECURITY_SESSION_FILTER_APPLY_FAILED:
    case WIFI_SECURITY_SESSION_FILTER_RESTORE_FAILED: return "restore_failed";
    default: return "invalid";
    }
}

static bool valid_bssid(const uint8_t bssid[6])
{
    uint8_t any = 0U;
    for (size_t i = 0; i < 6U; ++i) any |= bssid[i];
    return any != 0U && (bssid[0] & 1U) == 0U;
}

static bool parse_index(const char *text, size_t *index)
{
    if (text == NULL || text[0] == '\0' || index == NULL) return false;
    size_t value = 0U;
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        size_t digit = (size_t)(*p - '0');
        if (value > (SIZE_MAX - digit) / 10U) return false;
        value = value * 10U + digit;
    }
    if (value == 0U) return false;
    *index = value;
    return true;
}

static void release_snapshot(defense_target_t *targets,
                             size_t allocation_count)
{
    if (targets == NULL) return;
    secure_zero(targets, allocation_count * sizeof(*targets));
    def.runtime.scan_release(def.runtime.context, targets, allocation_count);
}

/* Build the hop channel set from the targets (or the whole snapshot). */
static void build_hop_channels_locked(void)
{
    def.hop_count = 0U;
    def.hop_index = 0U;
    def.hop_last_us = 0U;
    size_t entries = def.only ? def.target_count : def.allocation_count;
    for (size_t i = 0; i < entries &&
                       def.hop_count < DEFENSE_MAX_HOP_CHANNELS; ++i) {
        uint8_t ch = def.targets[i].channel;
        if (ch == 0U) continue;
        bool present = false;
        for (size_t j = 0; j < def.hop_count; ++j)
            if (def.hop_channels[j] == ch) { present = true; break; }
        if (!present) def.hop_channels[def.hop_count++] = ch;
    }
}

/* ---- session callbacks ---- */

static bool feature_validate(void *context)
{
    (void)context;
    bool valid;
    enter();
    valid = def.initialized && def.active_epoch != 0U && def.starting &&
            def.runtime_start_committed && !def.cancel_requested &&
            !def.stopping && def.targets != NULL && context_live_locked();
    leave();
    return valid;
}

static void feature_wipe(void *context)
{
    (void)context;
    defense_target_t *targets;
    size_t allocation_count;
    enter();
    targets = def.targets;
    allocation_count = def.allocation_count;
    defense_core_get_status(def.core, &def.last_status);
    merge_runtime_status_locked(&def.last_status);
    def.last_status.running = false;
    def.last_status.stopping = false;
    def.last_status.hop_channels = (uint8_t)def.hop_count;
    def.last_status.dwell_ms = (uint32_t)(DEFENSE_HOP_DWELL_US / 1000U);
    def.last_status.current_channel = def.current_channel;
    def.last_status.tune_failures = def.tune_failures;
    def.targets = NULL;
    def.target_count = 0U;
    def.allocation_count = 0U;
    def.hop_count = 0U;
    def.hop_index = 0U;
    def.current_channel = 0U;
    def.tune_failures = 0U;
    defense_csa_reset(&def.csa);
    defense_pmkid_reset(&def.pmkid);
    defense_decoy_reset(&def.decoy);
    def.starting = false;
    def.runtime_start_committed = false;
    def.running = false;
    def.stopping = false;
    def.cancel_requested = false;
    def.active_epoch = 0U;
    def.output_failed = false;
    memset(&def.filter, 0, sizeof(def.filter));
    def.only = false;
    def.active = false;
    defense_core_reset(def.core);
    leave();
    release_snapshot(targets, allocation_count);
}

static void feature_uncertainty(void *telemetry_context,
                                wifi_security_session_result_t result,
                                bool owned)
{
    (void)telemetry_context;
    bool was_stopping, output_failed;
    enter();
    ++def.report_sequence;
    was_stopping = def.stopping;
    output_failed = def.output_failed;
    if (owned) def.stopping = true;
    leave();
    const char *outcome = output_failed ? "output_failed" :
                          result_outcome(result, was_stopping);
    (void)publish_terminal(outcome);
}

/* Channel hop manager, invoked by the shared worker each poll iteration. */
static void feature_worker_poll(void *context)
{
    (void)context;
    enter();
    bool run = def.running && !def.stopping && def.targets != NULL;
    uint8_t next = 0U;
    size_t next_index = 0U;
    uint64_t now = 0U;
    bool csa_tune = false;
    defense_alert_t csa_alert;
    bool have_csa_alert = false;
    defense_alert_t pmkid_alert;
    bool have_pmkid_alert = false;
    if (run) {
        now = def.runtime.monotonic_us(def.runtime.context);
        merge_runtime_status_locked(&def.core->status);
        defense_csa_result_t verdict;
        if (defense_csa_poll(&def.csa, def.current_channel, now,
                             def.core->status.rx_drops, &verdict)) {
            defense_core_csa_verdict(def.core, &verdict, &csa_alert);
            have_csa_alert = true;
        }
        defense_pmkid_result_t pmkid_verdict;
        if (defense_pmkid_poll(&def.pmkid, def.current_channel, now,
                               def.core->status.rx_drops, &pmkid_verdict)) {
            defense_core_pmkid_verdict(def.core, &pmkid_verdict, &pmkid_alert);
            have_pmkid_alert = true;
        }
        uint8_t requested = defense_csa_requested_channel(&def.csa);
        if (requested == 0U)
            requested = defense_pmkid_requested_channel(&def.pmkid);
        if (requested != 0U && requested != def.current_channel) {
            next = requested;
            csa_tune = true;
        } else if (requested == 0U && def.hop_count > 1U &&
                   now >= def.hop_last_us &&
                   now - def.hop_last_us >= DEFENSE_HOP_DWELL_US) {
            next_index = (def.hop_index + 1U) % def.hop_count;
            next = def.hop_channels[next_index];
        }
    }
    leave();
    if (have_csa_alert && !publish_alert(&csa_alert)) return;
    if (have_pmkid_alert && !publish_alert(&pmkid_alert)) return;
    defense_decoy_request_t decoy_request;
    bool send_decoy = false;
    enter();
    if (def.running && !def.stopping && def.active && def.only &&
        def.targets != NULL) {
        wifi_security_runtime_status_t runtime = {0};
        def.runtime.status_snapshot(def.runtime.context, &runtime);
        if (runtime.running && runtime.module == WIFI_SECURITY_MODULE_DEFENSE &&
            runtime.generation != def.runtime_baseline_generation) {
            uint64_t tx_now = def.runtime.monotonic_us(def.runtime.context);
            for (size_t i = 0; i < def.target_count; ++i) {
                const defense_target_t *target = &def.targets[i];
                if (target->channel != def.current_channel ||
                    !target->wpa2_psk_ccmp) continue;
                if (defense_decoy_take(&def.decoy, def.active, def.only,
                                        target->wpa2_psk_ccmp,
                                        target->bssid, def.current_channel,
                                        tx_now, &decoy_request)) {
                    send_decoy = true;
                    increment(&def.core->status.decoy_tx_attempts);
                    defense_pmkid_invalidate_coverage(&def.pmkid);
                    break;
                }
            }
        }
    }
    leave();
    if (send_decoy) {
        bool accepted = def.runtime.transmit_decoy(
            def.runtime.context, decoy_request.bssid, decoy_request.station,
            decoy_request.channel);
        enter();
        if (accepted) increment(&def.core->status.decoy_tx_accepted);
        else increment(&def.core->status.decoy_tx_failed);
        leave();
        (void)publish_decoy_attempt(&decoy_request, accepted);
        return;
    }
    if (next != 0U && def.runtime.hop_channel != NULL) {
        bool tuned = def.runtime.hop_channel(def.runtime.context, next);
        enter();
        if (def.targets != NULL) {
            def.hop_last_us = now;
            if (csa_tune) defense_csa_tuned(&def.csa, next, now, tuned);
            if (tuned) {
                if (!csa_tune) def.hop_index = next_index;
                def.current_channel = next;
            }
            else increment(&def.tune_failures);
        }
        leave();
    }
}

static bool feature_consume(void *context, const wifi_security_frame_slot_t *slot,
                            const wifi_security_decoded_t *decoded)
{
    (void)context;
    if (slot == NULL || decoded == NULL) return false;

    enter();
    if (def.targets == NULL || def.stopping) {
        leave();
        return true;
    }
    /* Foreign beacons can be twin candidates, but cannot feed other
     * --only detectors. */
    if (def.only && !deauth_target_contains(&def.filter, decoded->bssid)) {
        defense_alert_t twin;
        size_t twin_count = defense_core_observe_twin(
            def.core, slot->bytes, slot->captured_len, slot->channel,
            slot->timestamp_us, &twin, 1U);
        increment(&def.core->status.filtered);
        leave();
        return twin_count == 0U || publish_alert(&twin);
    }
    uint64_t now_us = slot->timestamp_us;
    defense_pmkid_observation_t pmkid_observation;
    bool has_pmkid = defense_pmkid_parse(
        slot->bytes, slot->captured_len, decoded, slot->channel, now_us,
        &pmkid_observation);
    if (has_pmkid) {
        merge_runtime_status_locked(&def.core->status);
        (void)defense_pmkid_observe(&def.pmkid, &pmkid_observation,
                                    def.current_channel,
                                    def.core->status.rx_drops);
    }
    if (def.active && def.only) {
        if (decoded->kind == WIFI_SEC_FRAME_MGMT &&
            (decoded->subtype == 0x0cU || decoded->subtype == 0x0aU))
            defense_decoy_deauth(&def.decoy, decoded->bssid,
                                  slot->channel, now_us);
        if (has_pmkid && pmkid_observation.message == DEFENSE_PMKID_M1)
            defense_decoy_m1(&def.decoy, pmkid_observation.bssid,
                              pmkid_observation.station,
                              pmkid_observation.channel, now_us);
    }
    if (decoded->kind == WIFI_SEC_FRAME_BEACON)
        defense_csa_beacon(&def.csa, decoded->bssid, slot->channel);
    defense_alert_t alerts[6];
    size_t produced = defense_core_observe(
        def.core, slot->bytes, slot->captured_len, decoded, slot->truncated,
        slot->channel, slot->rssi, now_us, alerts, 6U);
    for (size_t i = 0; i < produced; ++i) {
        if (alerts[i].source != DEFENSE_SOURCE_CSA ||
            strcmp(alerts[i].type, "csa") != 0) continue;
        uint8_t to = (uint8_t)alerts[i].count;
        bool allowed = false;
        for (size_t j = 0; j < def.hop_count; ++j)
            if (def.hop_channels[j] == to) { allowed = true; break; }
        uint16_t interval_tu = 100U;
        if ((decoded->kind == WIFI_SEC_FRAME_BEACON ||
             decoded->kind == WIFI_SEC_FRAME_PROBE_RESPONSE) &&
            slot->captured_len >= 34U)
            interval_tu = (uint16_t)slot->bytes[32] |
                          ((uint16_t)slot->bytes[33] << 8U);
        merge_runtime_status_locked(&def.core->status);
        if (defense_csa_arm(&def.csa, alerts[i].bssid, slot->channel, to,
                            interval_tu, allowed, now_us,
                            def.core->status.rx_drops) &&
            def.current_channel == to)
            defense_csa_tuned(&def.csa, to, now_us, true);
    }
    leave();

    for (size_t i = 0; i < produced; ++i)
        if (!publish_alert(&alerts[i])) return false;

    /* Opportunistic expiry so stale flows surface without a dedicated timer. */
    defense_alert_t expired[WPS_GUARD_MAX_SESSIONS];
    enter();
    size_t expired_count = (def.targets != NULL && !def.stopping) ?
        defense_core_expire(def.core, now_us, expired, WPS_GUARD_MAX_SESSIONS) :
        0U;
    leave();
    for (size_t i = 0; i < expired_count; ++i)
        if (!publish_alert(&expired[i])) return false;
    return true;
}

/* ---- stop ---- */

static bool uncertain_cleanup(wifi_security_session_result_t result)
{
    return result == WIFI_SECURITY_SESSION_JOIN_TIMEOUT ||
           result == WIFI_SECURITY_SESSION_RESTORE_FAILED ||
           result == WIFI_SECURITY_SESSION_FILTER_RESTORE_FAILED ||
           result == WIFI_SECURITY_SESSION_CLEANUP_FAILED;
}

static bool stop_internal(uint32_t timeout_ms, bool publish_success,
                          uint64_t inherited_attempt)
{
    uint64_t attempt;
    enter();
    if (!context_live_locked()) {
        leave();
        return true;
    }
    bool start_pending = def.starting;
    bool owns_participant = inherited_attempt == 0U;
    attempt = owns_participant ? join_cleanup_attempt_locked() : inherited_attempt;
    if (start_pending) def.cancel_requested = true;
    def.stopping = true;
    bool pre_runtime_pending = start_pending && !def.runtime_start_committed;
    leave();

    if (pre_runtime_pending) {
        if (owns_participant) leave_cleanup_attempt(attempt);
        return true;
    }

    bool stopped = def.runtime.stop(def.runtime.context, timeout_ms);
    if (stopped) {
        enter();
        bool still_live = def.targets != NULL;
        start_pending = def.starting;
        bool cleanup_only = !still_live && !start_pending && def.stopping;
        if (cleanup_only) {
            def.runtime_start_committed = false;
            def.running = false;
            def.stopping = false;
            def.cancel_requested = false;
            def.active_epoch = 0U;
        }
        leave();
        if (still_live && !start_pending) feature_wipe(&def);
        if (start_pending || !publish_success) {
            if (owns_participant) leave_cleanup_attempt(attempt);
            return true;
        }
        bool published = publish_terminal("stopped");
        if (owns_participant) leave_cleanup_attempt(attempt);
        return published;
    }
    if (owns_participant) leave_cleanup_attempt(attempt);
    return false;
}

/* ---- public ---- */

bool defense_init(const defense_runtime_hooks_t *runtime_hooks,
                  const defense_output_hooks_t *output_hooks,
                  defense_core_t *core_storage)
{
    if (runtime_hooks == NULL || output_hooks == NULL ||
        core_storage == NULL ||
        runtime_hooks->enter == NULL || runtime_hooks->leave == NULL ||
        runtime_hooks->scan_snapshot == NULL ||
        runtime_hooks->scan_release == NULL ||
        runtime_hooks->monotonic_us == NULL ||
        runtime_hooks->status_snapshot == NULL ||
        runtime_hooks->hop_channel == NULL || runtime_hooks->start == NULL ||
        runtime_hooks->transmit_decoy == NULL ||
        runtime_hooks->stop == NULL || output_hooks->enter == NULL ||
        output_hooks->leave == NULL || output_hooks->write == NULL ||
        output_hooks->complete == NULL || output_hooks->idle == NULL)
        return false;
    if (def.initialized) {
        enter();
        bool busy = context_live_locked() || def.active_cleanup_attempt != 0U ||
                    !def.output.idle(def.output.context);
        leave();
        if (busy) return false;
    }
    memset(&def, 0, sizeof(def));
    def.runtime = *runtime_hooks;
    def.output = *output_hooks;
    def.core = core_storage;
    defense_core_init(def.core);
    def.initialized = true;
    return true;
}

bool defense_busy(void)
{
    if (!def.initialized) return false;
    enter();
    bool busy = context_live_locked() || def.active_cleanup_attempt != 0U ||
                !def.output.idle(def.output.context);
    leave();
    return busy;
}

void defense_report_output_failure(void)
{
    if (def.initialized) record_output_failure();
}

static int diagnostic(const char *outcome)
{
    char line[DEFENSE_LINE_MAX];
    int length = snprintf(line, sizeof(line), "[DEFENSE] REJECTED OUTCOME=%s\r\n",
                          outcome);
    if (length > 0 && (size_t)length < sizeof(line)) (void)publish(line, (size_t)length);
    return 1;
}

static int start_command(int argc, char **argv)
{
    /* defense start [--only idx...] [--active] */
    bool only = false;
    bool active = false;
    int idx_begin = 0;
    int idx_end = 0;
    int i = 2;
    if (i < argc && argv[i] != NULL && strcmp(argv[i], "--only") == 0) {
        only = true;
        ++i;
        idx_begin = i;
        while (i < argc && argv[i] != NULL && strcmp(argv[i], "--active") != 0) {
            size_t tmp;
            if (!parse_index(argv[i], &tmp)) return diagnostic("invalid");
            ++i;
        }
        idx_end = i;
        if (idx_end == idx_begin) return diagnostic("invalid");
    }
    if (i < argc && argv[i] != NULL && strcmp(argv[i], "--active") == 0) {
        active = true;
        ++i;
    }
    if (i != argc) return diagnostic("invalid");
    if (active && !only) return diagnostic("invalid");

    enter();
    if (context_live_locked() || def.active_cleanup_attempt != 0U ||
        !def.output.idle(def.output.context)) {
        leave();
        return diagnostic("busy");
    }
    def.starting = true;
    def.stopping = false;
    def.cancel_requested = false;
    def.output_failed = false;
    def.only = only;
    def.active = active;
    memset(&def.filter, 0, sizeof(def.filter));
    ++def.next_epoch;
    if (def.next_epoch == 0U) ++def.next_epoch;
    def.active_epoch = def.next_epoch;
    uint64_t epoch = def.active_epoch;
    uint64_t attempt = join_cleanup_attempt_locked();
    defense_core_init(def.core);
    memset(&def.last_status, 0, sizeof(def.last_status));
    wifi_security_runtime_status_t runtime_status = {0};
    def.runtime.status_snapshot(def.runtime.context, &runtime_status);
    def.runtime_baseline_generation = runtime_status.generation;
    leave();

    defense_target_t *targets = NULL;
    size_t allocation_count = 0U;
    if (!def.runtime.scan_snapshot(def.runtime.context, only, &targets,
                                   &allocation_count) ||
        targets == NULL || allocation_count == 0U) {
        if (targets != NULL) release_snapshot(targets, allocation_count);
        enter();
        if (def.active_epoch == epoch) {
            def.starting = false;
            def.stopping = false;
            def.cancel_requested = false;
            def.active_epoch = 0U;
        }
        leave();
        (void)publish_terminal("invalid");
        leave_cleanup_attempt(attempt);
        return 1;
    }

    size_t target_count = allocation_count;
    bool valid = true;
    deauth_target_filter_t filter = {0};
    if (only) {
        /* Validate indices and collect the selected BSSIDs. */
        target_count = 0U;
        for (size_t scan = 1U; scan <= allocation_count && valid; ++scan) {
            bool wanted = false;
            for (int a = idx_begin; a < idx_end; ++a) {
                size_t index;
                if (!parse_index(argv[a], &index) || index > allocation_count) {
                    valid = false;
                    break;
                }
                if (index == scan) wanted = true;
            }
            if (!valid) break;
            if (wanted) {
                if (!valid_bssid(targets[scan - 1U].bssid) ||
                    targets[scan - 1U].channel == 0U) {
                    valid = false;
                    break;
                }
                if (!deauth_target_add(&filter, targets[scan - 1U].bssid)) {
                    valid = false;
                    break;
                }
                if (target_count != scan - 1U)
                    targets[target_count] = targets[scan - 1U];
                ++target_count;
            }
        }
        if (target_count == 0U) valid = false;
        if (valid && target_count < allocation_count)
            secure_zero(targets + target_count,
                        (allocation_count - target_count) * sizeof(*targets));
    } else {
        /* Unfiltered monitoring uses the regulatory channel plan, never the
         * BSSIDs or channel set from a previous scan. */
        target_count = 0U;
    }

    if (valid && !defense_core_set_trusted(def.core, only ? targets : NULL,
                                           only ? target_count : 0U))
        valid = false;
    if (!valid) {
        release_snapshot(targets, allocation_count);
        enter();
        if (def.active_epoch == epoch) {
            def.starting = false;
            def.stopping = false;
            def.cancel_requested = false;
            def.active_epoch = 0U;
        }
        leave();
        (void)publish_terminal("invalid");
        leave_cleanup_attempt(attempt);
        return 1;
    }

    enter();
    bool cancelled = def.active_epoch != epoch || def.cancel_requested;
    if (cancelled) {
        if (def.active_epoch == epoch) {
            def.starting = false;
            def.stopping = false;
            def.cancel_requested = false;
            def.active_epoch = 0U;
        }
        leave();
        release_snapshot(targets, allocation_count);
        (void)publish_terminal("stopped");
        leave_cleanup_attempt(attempt);
        return 1;
    }
    def.targets = targets;
    def.target_count = target_count;
    def.allocation_count = allocation_count;
    def.filter = filter;
    build_hop_channels_locked();
    def.current_channel = def.hop_channels[0];
    uint32_t report_sequence = def.report_sequence;
    leave();

    const wifi_security_session_config_t config = {
        .module = WIFI_SECURITY_MODULE_DEFENSE,
        .initial_channel = def.hop_channels[0],
        .context = &def,
        .consume = feature_consume,
        .worker_poll = feature_worker_poll,
        .validate = feature_validate,
        .wipe = feature_wipe,
        .telemetry_context = &def,
        .uncertainty = feature_uncertainty,
    };
    enter();
    cancelled = def.active_epoch != epoch || def.cancel_requested ||
                def.stopping || def.targets == NULL;
    if (!cancelled) def.runtime_start_committed = true;
    leave();
    if (cancelled) {
        feature_wipe(&def);
        (void)publish_terminal("stopped");
        leave_cleanup_attempt(attempt);
        return 1;
    }
    wifi_security_session_result_t result =
        def.runtime.start(def.runtime.context, targets, target_count, &config);
    if (result != WIFI_SECURITY_SESSION_OK) {
        enter();
        if (result == WIFI_SECURITY_SESSION_CHANNEL_FAILED) {
            if (def.targets != NULL) increment(&def.tune_failures);
            else increment(&def.last_status.tune_failures);
        }
        bool reported = def.report_sequence != report_sequence;
        bool cancelled_epoch = result == WIFI_SECURITY_SESSION_CANCELLED ||
            (def.active_epoch == epoch &&
             (def.cancel_requested || def.stopping));
        bool retained = uncertain_cleanup(result) && def.targets != NULL;
        leave();
        if (!retained) {
            enter(); bool still_live = def.targets != NULL; leave();
            if (still_live) feature_wipe(&def);
        }
        if (!reported)
            (void)publish_terminal(cancelled_epoch ? "stopped" :
                                   result_outcome(result, false));
        leave_cleanup_attempt(attempt);
        return 1;
    }

    enter();
    cancelled = def.active_epoch != epoch || def.cancel_requested ||
                def.stopping || def.targets == NULL;
    size_t armed = def.target_count;
    uint32_t post_start_report = def.report_sequence;
    bool context_present = def.targets != NULL;
    if (!cancelled) {
        def.starting = false;
        def.runtime_start_committed = false;
        def.running = true;
        def.stopping = false;
        def.hop_last_us = def.runtime.monotonic_us(def.runtime.context);
    }
    leave();
    if (cancelled) {
        if (context_present) {
            bool stopped = def.runtime.stop(def.runtime.context, 5000U);
            enter();
            bool still_live = def.targets != NULL;
            bool reported = def.report_sequence != post_start_report;
            leave();
            if (stopped && still_live) feature_wipe(&def);
            if (stopped && !reported) (void)publish_terminal("stopped");
        }
        leave_cleanup_attempt(attempt);
        return 1;
    }
    char line[DEFENSE_LINE_MAX];
    int length = snprintf(line, sizeof(line),
                          "[DEFENSE] ARMED TARGETS=%zu ONLY=%u ACTIVE=%u\r\n",
                          armed, only ? 1U : 0U, active ? 1U : 0U);
    if (length > 0 && (size_t)length < sizeof(line))
        (void)publish(line, (size_t)length);
    leave_cleanup_attempt(attempt);
    return 0;
}

bool defense_stop(uint32_t timeout_ms)
{
    if (!def.initialized) return true;
    return stop_internal(timeout_ms, true, 0U);
}

int defense_command(int argc, char **argv)
{
    if (!def.initialized || argv == NULL || argc < 2 || argv[0] == NULL ||
        argv[1] == NULL || strcmp(argv[0], "defense") != 0)
        return diagnostic("invalid");
    if (strcmp(argv[1], "start") == 0) return start_command(argc, argv);
    if (strcmp(argv[1], "status") == 0) {
        if (argc != 2) return diagnostic("invalid");
        defense_status_t status;
        char line[DEFENSE_LINE_MAX];
        enter(); status_locked(&status); leave();
        int length = defense_format_status(line, sizeof(line), &status);
        return length > 0 && publish(line, (size_t)length) ? 0 : 1;
    }
    if (strcmp(argv[1], "stop") == 0) {
        if (argc != 2) return diagnostic("invalid");
        return defense_stop(5000U) ? 0 : 1;
    }
    return diagnostic("invalid");
}
