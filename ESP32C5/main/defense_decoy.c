#include "defense_decoy.h"

#include <string.h>

void defense_decoy_reset(defense_decoy_state_t *state)
{
    if (state != NULL) memset(state, 0, sizeof(*state));
}

static defense_decoy_row_t *find_or_add(defense_decoy_state_t *state,
                                         const uint8_t bssid[6])
{
    if (state == NULL || bssid == NULL) return NULL;
    defense_decoy_row_t *free_slot = NULL;
    for (size_t i = 0; i < DEFENSE_DECOY_SLOTS; ++i) {
        defense_decoy_row_t *row = &state->rows[i];
        if (row->used && memcmp(row->bssid, bssid, 6U) == 0) return row;
        if (!row->used && free_slot == NULL) free_slot = row;
    }
    if (free_slot == NULL) {
        if (state->capacity_drops != UINT32_MAX) ++state->capacity_drops;
        return NULL;
    }
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = true;
    memcpy(free_slot->bssid, bssid, 6U);
    return free_slot;
}

void defense_decoy_deauth(defense_decoy_state_t *state,
                           const uint8_t bssid[6], uint8_t channel,
                           uint64_t now_us)
{
    if (channel == 0U) return;
    defense_decoy_row_t *row = find_or_add(state, bssid);
    if (row == NULL) return;
    if (row->cadence_count != 0U && row->channel != channel)
        row->cadence_count = 0U;
    if (row->cadence_count == 0U || now_us < row->cadence_last_us ||
        now_us - row->cadence_first_us > UINT64_C(10000000)) {
        row->cadence_count = 1U;
        row->cadence_first_us = row->cadence_last_us = now_us;
        row->channel = channel;
        return;
    }
    if (row->channel != channel) {
        row->cadence_count = 1U;
        row->cadence_first_us = row->cadence_last_us = now_us;
        row->channel = channel;
        return;
    }
    uint64_t gap = now_us - row->cadence_last_us;
    if (gap < DEFENSE_DECOY_CADENCE_MIN_US) return;
    if (gap > DEFENSE_DECOY_CADENCE_MAX_US) {
        row->cadence_count = 1U;
        row->cadence_first_us = row->cadence_last_us = now_us;
        return;
    }
    if (row->cadence_count < 3U) ++row->cadence_count;
    row->cadence_last_us = now_us;
}

void defense_decoy_m1(defense_decoy_state_t *state,
                       const uint8_t bssid[6], const uint8_t station[6],
                       uint8_t channel, uint64_t now_us)
{
    if (station == NULL || channel == 0U) return;
    defense_decoy_row_t *row = find_or_add(state, bssid);
    if (row == NULL) return;
    if (row->cadence_count != 0U && row->channel != channel)
        row->cadence_count = 0U;
    row->have_m1 = true;
    row->m1_us = now_us;
    row->channel = channel;
    memcpy(row->station, station, 6U);
}

bool defense_decoy_take(defense_decoy_state_t *state, bool active, bool only,
                         bool wpa2_psk_ccmp, const uint8_t selected_bssid[6],
                         uint8_t current_channel, uint64_t now_us,
                         defense_decoy_request_t *out)
{
    if (state == NULL || out == NULL || !active || !only || !wpa2_psk_ccmp ||
        selected_bssid == NULL || current_channel == 0U ||
        state->attempts >= DEFENSE_DECOY_MAX_ATTEMPTS) return false;
    for (size_t i = 0; i < DEFENSE_DECOY_SLOTS; ++i) {
        defense_decoy_row_t *row = &state->rows[i];
        if (!row->used || !row->have_m1 || row->cadence_count < 3U ||
            row->channel != current_channel ||
            memcmp(row->bssid, selected_bssid, 6U) != 0 ||
            now_us < row->m1_us || now_us < row->cadence_last_us ||
            now_us - row->m1_us > DEFENSE_DECOY_CORRELATION_US ||
            now_us - row->cadence_last_us > DEFENSE_DECOY_CORRELATION_US ||
            (row->have_attempt && (now_us < row->last_attempt_us ||
             now_us - row->last_attempt_us < DEFENSE_DECOY_COOLDOWN_US)))
            continue;
        memset(out, 0, sizeof(*out));
        memcpy(out->bssid, row->bssid, 6U);
        memcpy(out->station, row->station, 6U);
        out->channel = row->channel;
        row->have_attempt = true;
        row->last_attempt_us = now_us;
        if (row->attempts != UINT8_MAX) ++row->attempts;
        ++state->attempts;
        row->cadence_count = 0U;
        row->have_m1 = false;
        return true;
    }
    return false;
}
