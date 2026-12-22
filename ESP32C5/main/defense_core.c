/* SPDX-FileCopyrightText: 2026 JanOS contributors */
/* SPDX-License-Identifier: Apache-2.0 */
#include "defense_core.h"

#include <stdio.h>
#include <string.h>

#include "sniffer_extended.h"

#define DEAUTH_SUBTYPE 0x0CU
#define DISASSOC_SUBTYPE 0x0AU

static void increment(uint32_t *value)
{
    if (*value != UINT32_MAX) ++*value;
}

const char *defense_source_name(defense_source_t source)
{
    switch (source) {
    case DEFENSE_SOURCE_DEAUTH: return "deauth";
    case DEFENSE_SOURCE_CSA: return "csa";
    case DEFENSE_SOURCE_WPS: return "wps";
    case DEFENSE_SOURCE_SAE: return "sae";
    case DEFENSE_SOURCE_TRUST: return "trust";
    case DEFENSE_SOURCE_TWIN: return "twin";
    case DEFENSE_SOURCE_PMKID: return "pmkid";
    default: return "unknown";
    }
}

const char *defense_severity_name(defense_severity_t severity)
{
    switch (severity) {
    case DEFENSE_SEVERITY_INFO: return "info";
    case DEFENSE_SEVERITY_WARN: return "warn";
    case DEFENSE_SEVERITY_ALERT: return "alert";
    default: return "info";
    }
}

void defense_core_init(defense_core_t *core)
{
    if (core == NULL) return;
    memset(core, 0, sizeof(*core));
    wps_guard_core_init(&core->wps);
    wifi_shield_wps_reset(&core->wps_wsc);
    defense_wps_sequence_reset(&core->wps_sequence);
    sae_guard_core_init(&core->sae);
    defense_sae_rate_reset(&core->sae_rate);
    wifi_trust_table_init(&core->trust_observed);
}

void defense_core_reset(defense_core_t *core)
{
    if (core == NULL) return;
    defense_core_init(core);
}

void defense_core_get_status(const defense_core_t *core,
                             defense_status_t *status)
{
    if (core == NULL || status == NULL) return;
    *status = core->status;
}

static bool bssid_equal(const uint8_t a[6], const uint8_t b[6])
{
    return memcmp(a, b, 6U) == 0;
}

static void note_alert(defense_core_t *core, const defense_alert_t *alert);

bool defense_core_set_trusted(defense_core_t *core,
                              const defense_target_t *targets, size_t count)
{
    if (core == NULL || (count != 0U && targets == NULL) ||
        count > DEFENSE_TWIN_MAX) return false;
    core->twin_trusted_count = 0U;
    core->twin_reported_count = 0U;
    for (size_t i = 0; i < count; ++i) {
        defense_ssid_t ssid;
        if (!defense_ssid_normalize(targets[i].ssid, targets[i].ssid_len,
                                    &ssid)) continue;
        size_t slot = core->twin_trusted_count++;
        memcpy(core->twin_trusted[slot].bssid, targets[i].bssid, 6U);
        core->twin_trusted[slot].ssid = ssid;
    }
    return true;
}

size_t defense_core_observe_twin(defense_core_t *core,
                                 const uint8_t *frame, size_t frame_len,
                                 uint8_t channel, uint64_t now_us,
                                 defense_alert_t *out, size_t capacity)
{
    if (core == NULL || out == NULL || capacity == 0U) return 0U;
    increment(&core->status.received);
    if (frame == NULL || core->twin_trusted_count == 0U) return 0U;
    sx_observation_t observation;
    if (!sx_parse(frame, frame_len, &observation) ||
        observation.source != SX_BEACON || !observation.ssid_present ||
        !observation.complete) return 0U;
    defense_ssid_t candidate;
    if (!defense_ssid_normalize(observation.ssid, observation.ssid_len,
                                &candidate)) return 0U;
    for (size_t i = 0; i < core->twin_trusted_count; ++i)
        if (bssid_equal(observation.bssid, core->twin_trusted[i].bssid))
            return 0U;
    for (size_t i = 0; i < core->twin_reported_count; ++i)
        if (bssid_equal(observation.bssid, core->twin_reported[i]))
            return 0U;
    for (size_t i = 0; i < core->twin_trusted_count; ++i) {
        if (!defense_ssid_similar(&core->twin_trusted[i].ssid, &candidate))
            continue;
        if (core->twin_reported_count == DEFENSE_TWIN_MAX) return 0U;
        memcpy(core->twin_reported[core->twin_reported_count++],
               observation.bssid, 6U);
        defense_alert_t alert = {0};
        alert.source = DEFENSE_SOURCE_TWIN;
        alert.severity = DEFENSE_SEVERITY_WARN;
        alert.alert = true;
        alert.type = "evil_twin_suspect";
        memcpy(alert.bssid, observation.bssid, 6U);
        alert.channel = channel;
        alert.count = 1U;
        alert.timestamp_us = now_us;
        note_alert(core, &alert);
        out[0] = alert;
        return 1U;
    }
    return 0U;
}

/* Deauth/disassoc rate tracker. Returns true when the per-BSSID window crosses
 * the flood threshold for the first time, filling *out as an ALERT. */
static bool deauth_observe(defense_core_t *core, const uint8_t bssid[6],
                           uint8_t channel, uint64_t now_us,
                           defense_alert_t *out)
{
    size_t free_slot = DEFENSE_DEAUTH_SLOTS;
    for (size_t i = 0; i < DEFENSE_DEAUTH_SLOTS; ++i) {
        if (!core->deauth[i].used) {
            if (free_slot == DEFENSE_DEAUTH_SLOTS) free_slot = i;
            continue;
        }
        if (!bssid_equal(core->deauth[i].bssid, bssid)) continue;
        if (now_us - core->deauth[i].window_start_us >=
            DEFENSE_DEAUTH_WINDOW_US) {
            core->deauth[i].window_start_us = now_us;
            core->deauth[i].count = 0U;
        }
        increment(&core->deauth[i].count);
        if (core->deauth[i].count == DEFENSE_DEAUTH_FLOOD_THRESHOLD) {
            out->source = DEFENSE_SOURCE_DEAUTH;
            out->severity = DEFENSE_SEVERITY_ALERT;
            out->alert = true;
            out->type = "deauth_flood";
            memcpy(out->bssid, bssid, 6U);
            out->channel = channel;
            out->count = core->deauth[i].count;
            out->timestamp_us = now_us;
            return true;
        }
        return false;
    }
    if (free_slot == DEFENSE_DEAUTH_SLOTS) return false;
    core->deauth[free_slot].used = true;
    memcpy(core->deauth[free_slot].bssid, bssid, 6U);
    core->deauth[free_slot].window_start_us = now_us;
    core->deauth[free_slot].count = 1U;
    return false;
}

static void note_alert(defense_core_t *core, const defense_alert_t *alert)
{
    if (alert->source >= DEFENSE_SOURCE_COUNT) return;
    if (alert->alert) increment(&core->status.alerts[alert->source]);
    else increment(&core->status.events[alert->source]);
}

void defense_core_csa_verdict(defense_core_t *core,
                              const defense_csa_result_t *result,
                              defense_alert_t *out)
{
    if (core == NULL || result == NULL || out == NULL) return;
    memset(out, 0, sizeof(*out));
    out->source = DEFENSE_SOURCE_CSA;
    out->alert = result->kind == DEFENSE_CSA_REDIRECT_EMPTY;
    out->severity = out->alert ? DEFENSE_SEVERITY_ALERT :
                    result->kind == DEFENSE_CSA_UNVERIFIED ?
                    DEFENSE_SEVERITY_WARN : DEFENSE_SEVERITY_INFO;
    out->type = result->kind == DEFENSE_CSA_REDIRECT_EMPTY ?
                "csa_redirect_empty" :
                result->kind == DEFENSE_CSA_TARGET_SEEN ?
                "csa_target_seen" : "csa_unverified";
    memcpy(out->bssid, result->bssid, 6U);
    out->channel = result->target_channel;
    out->timestamp_us = result->timestamp_us;
    out->coverage_known = true;
    out->listen_ms = result->listen_ms;
    out->rx_drops = result->rx_drops;
    note_alert(core, out);
}

void defense_core_pmkid_verdict(defense_core_t *core,
                                const defense_pmkid_result_t *result,
                                defense_alert_t *out)
{
    if (core == NULL || result == NULL || out == NULL) return;
    memset(out, 0, sizeof(*out));
    out->source = DEFENSE_SOURCE_PMKID;
    out->alert = result->kind == DEFENSE_PMKID_HALF_HANDSHAKE;
    out->severity = out->alert ? DEFENSE_SEVERITY_WARN :
                    result->kind == DEFENSE_PMKID_UNVERIFIED ?
                    DEFENSE_SEVERITY_WARN : DEFENSE_SEVERITY_INFO;
    out->type = result->kind == DEFENSE_PMKID_HALF_HANDSHAKE ?
                "pmkid_half_handshake" :
                result->kind == DEFENSE_PMKID_M2_SEEN ?
                "pmkid_m2_seen" : "pmkid_unverified";
    memcpy(out->bssid, result->bssid, 6U);
    out->channel = result->channel;
    out->timestamp_us = result->timestamp_us;
    out->coverage_known = true;
    out->listen_ms = result->listen_ms;
    out->rx_drops = result->rx_drops;
    note_alert(core, out);
}

size_t defense_core_observe(defense_core_t *core,
                            const uint8_t *frame, size_t frame_len,
                            const wifi_security_decoded_t *decoded,
                            bool truncated, uint8_t channel, int8_t rssi,
                            uint64_t now_us,
                            defense_alert_t *out, size_t capacity)
{
    if (core == NULL || decoded == NULL || out == NULL || capacity == 0U)
        return 0U;
    increment(&core->status.received);
    size_t produced = 0U;

    /* Deauth / Disassoc rate. */
    if (decoded->kind == WIFI_SEC_FRAME_MGMT &&
        (decoded->subtype == DEAUTH_SUBTYPE ||
         decoded->subtype == DISASSOC_SUBTYPE)) {
        defense_alert_t alert;
        memset(&alert, 0, sizeof(alert));
        if (produced < capacity &&
            deauth_observe(core, decoded->bssid, channel, now_us, &alert)) {
            note_alert(core, &alert);
            out[produced++] = alert;
        }
    }

    /* WPS fragment forensics. */
    wps_guard_fragment_t fragment;
    if (produced < capacity &&
        wps_guard_decode_fragment(decoded, truncated, now_us, &fragment)) {
        fragment.channel = channel;
        fragment.rssi = rssi;
        wps_guard_event_t event;
        wps_guard_reason_t reason = wps_guard_observe(&core->wps, &fragment,
                                                      &event);
        bool anomaly = (reason >= WPS_GUARD_FIRST_MISSING_LENGTH &&
                        reason <= WPS_GUARD_EMPTY_MORE_FRAGMENT) ||
                       reason == WPS_GUARD_INVALID_ENVELOPE;
        bool retry = reason == WPS_GUARD_RETRANSMISSION;
        if (anomaly || retry) {
            defense_alert_t alert;
            memset(&alert, 0, sizeof(alert));
            alert.source = DEFENSE_SOURCE_WPS;
            alert.severity = anomaly ? DEFENSE_SEVERITY_ALERT :
                                       DEFENSE_SEVERITY_WARN;
            alert.alert = anomaly;
            alert.type = anomaly ? "wps_anomaly" : "wps_retry";
            memcpy(alert.bssid, fragment.bssid, 6U);
            alert.channel = channel;
            alert.count = 1U;
            alert.timestamp_us = now_us;
            note_alert(core, &alert);
            out[produced++] = alert;
        }
        if ((reason == WPS_GUARD_NONE || reason == WPS_GUARD_COMPLETE) &&
            produced < capacity) {
            const uint8_t *payload = NULL;
            size_t payload_len = 0U;
            if (wps_guard_payload_view(decoded, &fragment, &payload,
                                       &payload_len)) {
                wifi_shield_wps_message_t message = wifi_shield_wps_observe(
                    &core->wps_wsc, &fragment, payload, payload_len);
                if (defense_wps_sequence_observe(&core->wps_sequence,
                                                  &fragment, message)) {
                    defense_alert_t alert = {0};
                    alert.source = DEFENSE_SOURCE_WPS;
                    alert.severity = DEFENSE_SEVERITY_WARN;
                    alert.alert = true;
                    alert.type = "wps_pin_brute_suspect";
                    memcpy(alert.bssid, fragment.bssid, 6U);
                    alert.channel = channel;
                    alert.count = DEFENSE_WPS_FAILURE_THRESHOLD;
                    alert.timestamp_us = now_us;
                    note_alert(core, &alert);
                    out[produced++] = alert;
                }
            }
        }
    }

    /* SAE authentication forensics. */
    sae_guard_observation_t sae_obs;
    if (produced < capacity &&
        sae_guard_parse(decoded, truncated, now_us, &sae_obs)) {
        sae_obs.channel = channel;
        sae_obs.rssi = rssi;
        sae_guard_event_t event;
        if (sae_guard_observe(&core->sae, &sae_obs, &event)) {
            bool anomaly = event.reason == SAE_GUARD_EVENT_MALFORMED ||
                           event.reason == SAE_GUARD_EVENT_UNCONFIRMED_COMMITS ||
                           event.reason == SAE_GUARD_EVENT_GROUP_CHURN;
            if (anomaly) {
                defense_alert_t alert;
                memset(&alert, 0, sizeof(alert));
                alert.source = DEFENSE_SOURCE_SAE;
                alert.severity = DEFENSE_SEVERITY_ALERT;
                alert.alert = true;
                alert.type =
                    event.reason == SAE_GUARD_EVENT_MALFORMED ? "sae_malformed" :
                    event.reason == SAE_GUARD_EVENT_GROUP_CHURN ? "sae_group_churn" :
                                                                  "sae_unconfirmed";
                memcpy(alert.bssid, sae_obs.bssid, 6U);
                alert.channel = channel;
                alert.count = event.commits;
                alert.timestamp_us = now_us;
                note_alert(core, &alert);
                out[produced++] = alert;
            }
        }
        uint32_t commit_rate = 0U, token_rate = 0U;
        defense_sae_rate_kind_t rate_kind = defense_sae_rate_observe(
            &core->sae_rate, &sae_obs, &commit_rate, &token_rate);
        if (commit_rate != 0U) core->status.sae_commit_ps_x10 = commit_rate;
        if (token_rate != 0U) core->status.sae_token_ps_x10 = token_rate;
        if (rate_kind != DEFENSE_SAE_RATE_NONE && produced < capacity) {
            defense_alert_t alert = {0};
            alert.source = DEFENSE_SOURCE_SAE;
            alert.severity = DEFENSE_SEVERITY_WARN;
            alert.alert = true;
            alert.type = rate_kind == DEFENSE_SAE_COMMIT_FLOOD ?
                         "sae_commit_flood" : "sae_token_burst_suspect";
            memcpy(alert.bssid, sae_obs.bssid, 6U);
            alert.channel = channel;
            alert.count = rate_kind == DEFENSE_SAE_COMMIT_FLOOD ?
                          core->status.sae_commit_ps_x10 :
                          core->status.sae_token_ps_x10;
            alert.timestamp_us = now_us;
            note_alert(core, &alert);
            out[produced++] = alert;
        }
    }

    /* Wi-Fi trust drift vs passive baseline. Needs the raw frame. */
    if (produced < capacity && frame != NULL && frame_len != 0U) {
        sx_observation_t observation;
        if (sx_parse(frame, frame_len, &observation)) {
            wifi_trust_builder_t *builder = NULL;
            wifi_trust_field_mask_t conflicts = 0U;
            wifi_trust_ingest_result_t ingested =
                wifi_trust_table_observe_with_workspace(
                    &core->trust_observed, &observation,
                    observation.advertised_channel, now_us,
                    &builder, &conflicts, &core->trust_workspace);
            wifi_trust_profile_t current;
            memset(&current, 0, sizeof(current));
            size_t differences = 0U;
            wifi_trust_event_t events[WIFI_TRUST_REASON_COUNT];
            if ((ingested == WIFI_TRUST_INGEST_ACCEPTED ||
                 ingested == WIFI_TRUST_INGEST_CONFLICT) && builder != NULL &&
                wifi_trust_builder_snapshot(builder, &current)) {
                bool known = false;
                for (size_t i = 0; i < core->trust_baseline_count; ++i) {
                    if (bssid_equal(core->trust_baseline[i].bssid,
                                    current.bssid)) {
                        differences = wifi_trust_diff(&core->trust_baseline[i],
                                                      &current, events,
                                                      WIFI_TRUST_REASON_COUNT);
                        known = true;
                        break;
                    }
                }
                /* First time we see this BSSID, record it as baseline. */
                if (!known &&
                    core->trust_baseline_count < DEFENSE_TRUST_BASELINE_MAX) {
                    core->trust_baseline[core->trust_baseline_count++] = current;
                }
            }
            if (differences != 0U) {
                defense_alert_t alert;
                memset(&alert, 0, sizeof(alert));
                alert.source = DEFENSE_SOURCE_TRUST;
                alert.severity = DEFENSE_SEVERITY_ALERT;
                alert.alert = true;
                alert.type = "trust_drift";
                memcpy(alert.bssid, current.bssid, 6U);
                alert.channel = current.channel != 0U ? current.channel : channel;
                alert.count = (uint32_t)differences;
                alert.timestamp_us = now_us;
                note_alert(core, &alert);
                out[produced++] = alert;
            }
        }
    }

    /* CSA / ECSA. Needs the raw frame. */
    if (produced < capacity && frame != NULL && frame_len != 0U) {
        csa_event_t csa;
        if (csa_parse(frame, frame_len, channel, rssi, &csa) &&
            bssid_equal(csa.bssid, decoded->bssid) &&
            csa_rate_allow(&core->csa_rate, &csa, (uint32_t)(now_us / 1000ULL))) {
            defense_alert_t alert;
            memset(&alert, 0, sizeof(alert));
            alert.source = DEFENSE_SOURCE_CSA;
            alert.severity = DEFENSE_SEVERITY_WARN;
            alert.alert = false;
            alert.type = "csa";
            memcpy(alert.bssid, csa.bssid, 6U);
            alert.channel = channel;
            alert.count = csa.target_channel;
            alert.timestamp_us = now_us;
            note_alert(core, &alert);
            out[produced++] = alert;
        }
    }

    return produced;
}

size_t defense_core_expire(defense_core_t *core, uint64_t now_us,
                           defense_alert_t *out, size_t capacity)
{
    if (core == NULL) return 0U;
    (void)sae_guard_expire(&core->sae, now_us);
    (void)wifi_shield_wps_expire(&core->wps_wsc, now_us);
    defense_wps_sequence_expire(&core->wps_sequence, now_us);
    for (size_t i = 0; i < DEFENSE_DEAUTH_SLOTS; ++i) {
        if (core->deauth[i].used &&
            now_us - core->deauth[i].window_start_us >=
                DEFENSE_DEAUTH_WINDOW_US) {
            core->deauth[i].used = false;
            core->deauth[i].count = 0U;
        }
    }
    if (out == NULL || capacity == 0U) {
        wps_guard_event_t scratch[WPS_GUARD_MAX_SESSIONS];
        (void)wps_guard_expire(&core->wps, now_us, scratch,
                               WPS_GUARD_MAX_SESSIONS);
        return 0U;
    }
    wps_guard_event_t expired[WPS_GUARD_MAX_SESSIONS];
    size_t count = wps_guard_expire(&core->wps, now_us, expired,
                                    WPS_GUARD_MAX_SESSIONS);
    size_t produced = 0U;
    for (size_t i = 0; i < count && produced < capacity; ++i) {
        defense_alert_t alert;
        memset(&alert, 0, sizeof(alert));
        alert.source = DEFENSE_SOURCE_WPS;
        alert.severity = DEFENSE_SEVERITY_INFO;
        alert.alert = false;
        alert.type = "wps_timeout";
        memcpy(alert.bssid, expired[i].fragment.bssid, 6U);
        alert.channel = expired[i].fragment.channel;
        alert.count = 1U;
        alert.timestamp_us = now_us;
        note_alert(core, &alert);
        out[produced++] = alert;
    }
    return produced;
}

int defense_format_line(char *out, size_t capacity, const defense_alert_t *alert)
{
    if (out == NULL || capacity == 0U || alert == NULL ||
        alert->type == NULL || alert->source >= DEFENSE_SOURCE_COUNT)
        return 0;
    int written = snprintf(
        out, capacity,
        "[DEFENSE] %s SOURCE=%s TYPE=%s "
        "BSSID=%02X:%02X:%02X:%02X:%02X:%02X CH=%u SEVERITY=%s",
        alert->alert ? "ALERT" : "EVENT",
        defense_source_name(alert->source), alert->type,
        alert->bssid[0], alert->bssid[1], alert->bssid[2],
        alert->bssid[3], alert->bssid[4], alert->bssid[5],
        (unsigned)alert->channel, defense_severity_name(alert->severity));
    if (written <= 0 || (size_t)written >= capacity) return 0;
    size_t used = (size_t)written;
    if (alert->coverage_known) {
        written = snprintf(out + used, capacity - used,
                           " LISTEN_MS=%u RX_DROPS=%u",
                           (unsigned)alert->listen_ms,
                           (unsigned)alert->rx_drops);
        if (written <= 0 || (size_t)written >= capacity - used) return 0;
        used += (size_t)written;
    }
    if (capacity - used < 3U) return 0;
    memcpy(out + used, "\r\n", 3U);
    return (int)(used + 2U);
}

int defense_format_status(char *out, size_t capacity,
                          const defense_status_t *status)
{
    if (out == NULL || capacity == 0U || status == NULL) return 0;
    int written = snprintf(
        out, capacity,
        "[DEFENSE] STATUS RUNNING=%u STOPPING=%u RX=%u FILTERED=%u "
        "DEAUTH=%u/%u CSA=%u/%u WPS=%u/%u SAE=%u/%u TRUST=%u/%u TWIN=%u/%u PMKID=%u/%u "
        "SAE_COMMIT_PS_X10=%u SAE_TOKEN_PS_X10=%u "
        "RX_DROPS=%u OUTPUT_FAIL=%u CHANNELS=%u DWELL_MS=%u CH=%u TUNE_FAIL=%u "
        "TX_ATTEMPTS=%u TX_ACCEPTED=%u TX_FAILED=%u\r\n",
        status->running ? 1U : 0U, status->stopping ? 1U : 0U,
        (unsigned)status->received, (unsigned)status->filtered,
        (unsigned)status->alerts[DEFENSE_SOURCE_DEAUTH],
        (unsigned)status->events[DEFENSE_SOURCE_DEAUTH],
        (unsigned)status->alerts[DEFENSE_SOURCE_CSA],
        (unsigned)status->events[DEFENSE_SOURCE_CSA],
        (unsigned)status->alerts[DEFENSE_SOURCE_WPS],
        (unsigned)status->events[DEFENSE_SOURCE_WPS],
        (unsigned)status->alerts[DEFENSE_SOURCE_SAE],
        (unsigned)status->events[DEFENSE_SOURCE_SAE],
        (unsigned)status->alerts[DEFENSE_SOURCE_TRUST],
        (unsigned)status->events[DEFENSE_SOURCE_TRUST],
        (unsigned)status->alerts[DEFENSE_SOURCE_TWIN],
        (unsigned)status->events[DEFENSE_SOURCE_TWIN],
        (unsigned)status->alerts[DEFENSE_SOURCE_PMKID],
        (unsigned)status->events[DEFENSE_SOURCE_PMKID],
        (unsigned)status->sae_commit_ps_x10,
        (unsigned)status->sae_token_ps_x10,
        (unsigned)status->rx_drops, (unsigned)status->output_failures,
        (unsigned)status->hop_channels, (unsigned)status->dwell_ms,
        (unsigned)status->current_channel, (unsigned)status->tune_failures,
        (unsigned)status->decoy_tx_attempts,
        (unsigned)status->decoy_tx_accepted,
        (unsigned)status->decoy_tx_failed);
    if (written <= 0 || (size_t)written >= capacity) return 0;
    return written;
}
