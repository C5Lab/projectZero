/* SPDX-FileCopyrightText: 2026 JanOS contributors */
/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DEFENSE_CORE_H
#define DEFENSE_CORE_H

/* Pure classification + flat alert formatting for the unified `defense`
 * command. Wraps the proven detector cores (deauth/disassoc rate, CSA,
 * WPS fragment forensics, SAE authentication forensics, Wi-Fi trust diff)
 * behind one pure function over a decoded frame plus one flat line printer.
 *
 * No tasks, queues or radio leases live here. The runtime adapter owns the
 * single security_worker, the single promiscuous callback and the one output
 * sink. The core is caller-serialized caller-owned storage. */

#include "csa_detector_core.h"
#include "defense_csa.h"
#include "defense_evil_twin.h"
#include "defense_target.h"
#include "defense_sae_rate.h"
#include "defense_wps_sequence.h"
#include "defense_pmkid.h"
#include "sae_guard_core.h"
#include "wifi_security_frame.h"
#include "wifi_trust_core.h"
#include "wps_guard_core.h"

#define DEFENSE_LINE_MAX 512U
#define DEFENSE_DEAUTH_SLOTS 16U
/* Deauth/disassoc frames per BSSID within this window raise a flood ALERT. */
#define DEFENSE_DEAUTH_WINDOW_US UINT64_C(10000000)
#define DEFENSE_DEAUTH_FLOOD_THRESHOLD 3U
/* Trust baseline: how many profiles we retain from the passive warm-up. */
#define DEFENSE_TRUST_BASELINE_MAX 64U
#define DEFENSE_TWIN_MAX 64U

/* Which detector produced an alert/event line. SOURCE= token in the output. */
typedef enum {
    DEFENSE_SOURCE_DEAUTH = 0,
    DEFENSE_SOURCE_CSA,
    DEFENSE_SOURCE_WPS,
    DEFENSE_SOURCE_SAE,
    DEFENSE_SOURCE_TRUST,
    DEFENSE_SOURCE_TWIN,
    DEFENSE_SOURCE_PMKID,
    DEFENSE_SOURCE_COUNT
} defense_source_t;

typedef enum {
    DEFENSE_SEVERITY_INFO = 0,
    DEFENSE_SEVERITY_WARN,
    DEFENSE_SEVERITY_ALERT
} defense_severity_t;

/* A single flat observation ready for the one `[DEFENSE]` printer. TYPE is a
 * short fixed token owned by the producing detector; no free-form strings are
 * accepted from the wire. kind selects ALERT vs EVENT: ALERT means "someone is
 * likely attacking you", EVENT is benign activity worth surfacing. */
typedef struct {
    defense_source_t source;
    defense_severity_t severity;
    bool alert; /* true => ALERT, false => EVENT. */
    const char *type;
    uint8_t bssid[6];
    uint8_t channel;
    uint32_t count;
    uint64_t timestamp_us;
    bool coverage_known;
    uint32_t listen_ms, rx_drops;
} defense_alert_t;

/* Per-source saturating counters for `defense status`. */
typedef struct {
    uint32_t received;
    uint32_t filtered;
    uint32_t alerts[DEFENSE_SOURCE_COUNT];
    uint32_t events[DEFENSE_SOURCE_COUNT];
    uint32_t rx_drops;
    uint32_t output_failures;
    uint32_t tune_failures;
    uint32_t sae_commit_ps_x10, sae_token_ps_x10;
    uint32_t decoy_tx_attempts, decoy_tx_accepted, decoy_tx_failed;
    uint32_t dwell_ms;
    uint8_t hop_channels;
    uint8_t current_channel;
    bool running;
    bool stopping;
} defense_status_t;

/* Caller-owned, caller-serialized. Holds the detector cores plus counters. */
typedef struct {
    wps_guard_core_t wps;
    wifi_shield_wps_table_t wps_wsc;
    defense_wps_sequence_t wps_sequence;
    sae_guard_core_t sae;
    defense_sae_rate_t sae_rate;
    csa_rate_limit_t csa_rate;
    /* Deauth/disassoc rate per BSSID, compact fixed table. */
    struct {
        uint8_t bssid[6];
        uint32_t count;
        uint64_t window_start_us;
        bool used;
    } deauth[DEFENSE_DEAUTH_SLOTS];
    /* Passive trust baseline captured during warm-up, diffed against live. */
    wifi_trust_table_t trust_observed;
    wifi_trust_observe_workspace_t trust_workspace;
    wifi_trust_profile_t trust_baseline[DEFENSE_TRUST_BASELINE_MAX];
    size_t trust_baseline_count;
    struct {
        uint8_t bssid[6];
        defense_ssid_t ssid;
    } twin_trusted[DEFENSE_TWIN_MAX];
    size_t twin_trusted_count;
    uint8_t twin_reported[DEFENSE_TWIN_MAX][6];
    size_t twin_reported_count;
    defense_status_t status;
} defense_core_t;

void defense_core_init(defense_core_t *core);
void defense_core_reset(defense_core_t *core);
void defense_core_get_status(const defense_core_t *core,
                             defense_status_t *status);
/* Only explicit --only selections populate this list. The first observed
 * beacon can never silently become a trusted SSID. Invalid names are skipped. */
bool defense_core_set_trusted(defense_core_t *core,
                              const defense_target_t *targets, size_t count);
/* Foreign --only beacons reach this classifier without entering the other
 * detectors. Returns at most one suspicion alert. */
size_t defense_core_observe_twin(defense_core_t *core,
                                 const uint8_t *frame, size_t frame_len,
                                 uint8_t channel, uint64_t now_us,
                                 defense_alert_t *out, size_t capacity);
void defense_core_csa_verdict(defense_core_t *core,
                              const defense_csa_result_t *result,
                              defense_alert_t *out);
void defense_core_pmkid_verdict(defense_core_t *core,
                                const defense_pmkid_result_t *result,
                                defense_alert_t *out);

/* Classify one decoded frame against every detector. Borrowed views (frame
 * bytes, decoded) are valid only for this call. At most `capacity` alerts are
 * written to `out`; the return is the number produced (never > capacity).
 * channel/rssi/now_us come from the adapter's copied slot. The raw MAC frame
 * (`frame`,`frame_len`) is required by CSA and trust parsing. */
size_t defense_core_observe(defense_core_t *core,
                            const uint8_t *frame, size_t frame_len,
                            const wifi_security_decoded_t *decoded,
                            bool truncated, uint8_t channel, int8_t rssi,
                            uint64_t now_us,
                            defense_alert_t *out, size_t capacity);

/* Expire stale detector flows. Returns alerts produced by expiry (WPS flow
 * timeouts surface as EVENT lines), bounded by capacity. */
size_t defense_core_expire(defense_core_t *core, uint64_t now_us,
                           defense_alert_t *out, size_t capacity);

/* Format one flat line:
 *   [DEFENSE] ALERT|EVENT SOURCE=<..> TYPE=<..> BSSID=<..> CH=<..> SEVERITY=<..>
 * Returns bytes written (excluding NUL), 0 on failure. Always CRLF-terminated. */
int defense_format_line(char *out, size_t capacity, const defense_alert_t *alert);

/* Format the status summary block (one line). */
int defense_format_status(char *out, size_t capacity,
                          const defense_status_t *status);

const char *defense_source_name(defense_source_t source);
const char *defense_severity_name(defense_severity_t severity);

#endif
