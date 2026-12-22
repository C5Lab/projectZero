#include "defense_wps_sequence.h"

#include <string.h>

void defense_wps_sequence_reset(defense_wps_sequence_t *state)
{
    if (state != NULL) memset(state, 0, sizeof(*state));
}

void defense_wps_sequence_expire(defense_wps_sequence_t *state,
                                 uint64_t now_us)
{
    if (state == NULL) return;
    for (size_t i = 0; i < DEFENSE_WPS_PAIR_MAX; ++i) {
        defense_wps_pair_t *p = &state->pairs[i];
        if (p->active && now_us >= p->last_seen_us &&
            now_us - p->last_seen_us >= DEFENSE_WPS_WINDOW_US)
            memset(p, 0, sizeof(*p));
    }
}

bool defense_wps_sequence_observe(defense_wps_sequence_t *state,
                                   const wps_guard_fragment_t *fragment,
                                   wifi_shield_wps_message_t message)
{
    if (state == NULL || fragment == NULL || message == WIFI_SHIELD_WPS_UNKNOWN ||
        fragment->more_fragments || fragment->input_truncated ||
        fragment->envelope_reason != WPS_GUARD_NONE) return false;
    defense_wps_sequence_expire(state, fragment->timestamp_us);
    size_t free_slot = DEFENSE_WPS_PAIR_MAX;
    size_t found = DEFENSE_WPS_PAIR_MAX;
    for (size_t i = 0; i < DEFENSE_WPS_PAIR_MAX; ++i) {
        defense_wps_pair_t *p = &state->pairs[i];
        if (!p->active) {
            if (free_slot == DEFENSE_WPS_PAIR_MAX) free_slot = i;
            continue;
        }
        if (memcmp(p->bssid, fragment->bssid, 6U) == 0 &&
            memcmp(p->station, fragment->station, 6U) == 0) {
            found = i;
            break;
        }
    }
    if (found == DEFENSE_WPS_PAIR_MAX) {
        if (free_slot == DEFENSE_WPS_PAIR_MAX) {
            if (state->capacity_drops != UINT32_MAX) ++state->capacity_drops;
            return false;
        }
        found = free_slot;
        defense_wps_pair_t *p = &state->pairs[found];
        memset(p, 0, sizeof(*p));
        p->active = true;
        memcpy(p->bssid, fragment->bssid, 6U);
        memcpy(p->station, fragment->station, 6U);
        p->window_start_us = fragment->timestamp_us;
    }
    defense_wps_pair_t *p = &state->pairs[found];
    if (fragment->timestamp_us < p->last_seen_us) return false;
    p->last_seen_us = fragment->timestamp_us;
    if (fragment->timestamp_us - p->window_start_us >= DEFENSE_WPS_WINDOW_US) {
        p->window_start_us = fragment->timestamp_us;
        p->failures = 0U;
        p->stage = 0U;
        p->reported = false;
        p->have_last = false;
    }
    if (p->have_last && p->last_eap_id == fragment->eap_id &&
        p->last_hash == fragment->payload_hash &&
        p->last_direction == fragment->direction &&
        p->last_message == message) return false;
    p->have_last = true;
    p->last_eap_id = fragment->eap_id;
    p->last_hash = fragment->payload_hash;
    p->last_direction = fragment->direction;
    p->last_message = message;
    switch (message) {
    case WIFI_SHIELD_WPS_M1:
        p->stage = fragment->direction == WPS_GUARD_DIR_AP_TO_STA ? 1U : 0U;
        break;
    case WIFI_SHIELD_WPS_M2:
        p->stage = fragment->direction == WPS_GUARD_DIR_STA_TO_AP &&
                   p->stage == 1U ? 2U : 0U;
        break;
    case WIFI_SHIELD_WPS_M3:
        p->stage = fragment->direction == WPS_GUARD_DIR_AP_TO_STA &&
                   p->stage == 2U ? 3U : 0U;
        break;
    case WIFI_SHIELD_WPS_M4:
        p->stage = fragment->direction == WPS_GUARD_DIR_STA_TO_AP &&
                   p->stage == 3U ? 4U : 0U;
        break;
    case WIFI_SHIELD_WPS_NACK:
        if (p->stage == 4U && p->failures != UINT8_MAX) ++p->failures;
        p->stage = 0U;
        if (!p->reported && p->failures >= DEFENSE_WPS_FAILURE_THRESHOLD) {
            p->reported = true;
            return true;
        }
        break;
    case WIFI_SHIELD_WPS_DONE:
        p->failures = 0U;
        p->stage = 0U;
        break;
    default:
        break;
    }
    return false;
}
