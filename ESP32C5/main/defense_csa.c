#include "defense_csa.h"

#include <string.h>

void defense_csa_reset(defense_csa_state_t *state)
{
    if (state != NULL) memset(state, 0, sizeof(*state));
}

bool defense_csa_arm(defense_csa_state_t *state, const uint8_t bssid[6],
                     uint8_t from, uint8_t target, uint16_t interval_tu,
                     bool allowed, uint64_t now_us, uint32_t rx_drops)
{
    if (state == NULL || bssid == NULL || from == 0U || target == 0U)
        return false;
    size_t free_slot = DEFENSE_CSA_PENDING_MAX;
    for (size_t i = 0; i < DEFENSE_CSA_PENDING_MAX; ++i) {
        if (state->pending[i].active &&
            memcmp(state->pending[i].bssid, bssid, 6U) == 0) {
            free_slot = i;
            break;
        }
        if (!state->pending[i].active && free_slot == DEFENSE_CSA_PENDING_MAX)
            free_slot = i;
    }
    if (free_slot == DEFENSE_CSA_PENDING_MAX) {
        if (state->capacity_drops != UINT32_MAX) ++state->capacity_drops;
        return false;
    }
    defense_csa_pending_t *pending = &state->pending[free_slot];
    memset(pending, 0, sizeof(*pending));
    pending->active = true;
    pending->allowed = allowed;
    memcpy(pending->bssid, bssid, 6U);
    pending->from_channel = from;
    pending->target_channel = target;
    pending->start_us = now_us;
    pending->drops_at_start = rx_drops;
    uint64_t interval_us = (interval_tu == 0U ? 100U : interval_tu) * UINT64_C(1024);
    pending->min_listen_us = interval_us * 3U;
    if (pending->min_listen_us < DEFENSE_CSA_MIN_LISTEN_US)
        pending->min_listen_us = DEFENSE_CSA_MIN_LISTEN_US;
    if (pending->min_listen_us > UINT64_C(1500000))
        pending->min_listen_us = UINT64_C(1500000);
    return true;
}

uint8_t defense_csa_requested_channel(const defense_csa_state_t *state)
{
    if (state == NULL) return 0U;
    for (size_t i = 0; i < DEFENSE_CSA_PENDING_MAX; ++i)
        if (state->pending[i].active && state->pending[i].allowed &&
            !state->pending[i].seen && !state->pending[i].tune_failed)
            return state->pending[i].target_channel;
    return 0U;
}

void defense_csa_tuned(defense_csa_state_t *state, uint8_t channel,
                       uint64_t now_us, bool success)
{
    if (state == NULL) return;
    for (size_t i = 0; i < DEFENSE_CSA_PENDING_MAX; ++i) {
        defense_csa_pending_t *p = &state->pending[i];
        if (!p->active || p->target_channel != channel) continue;
        if (!success) { p->tune_failed = true; p->listening = false; }
        else { p->listening = true; p->last_us = now_us; }
    }
}

void defense_csa_beacon(defense_csa_state_t *state, const uint8_t bssid[6],
                        uint8_t channel)
{
    if (state == NULL || bssid == NULL) return;
    for (size_t i = 0; i < DEFENSE_CSA_PENDING_MAX; ++i) {
        defense_csa_pending_t *p = &state->pending[i];
        if (p->active && p->target_channel == channel && p->listening &&
            memcmp(p->bssid, bssid, 6U) == 0) p->seen = true;
    }
}

bool defense_csa_poll(defense_csa_state_t *state, uint8_t current_channel,
                      uint64_t now_us, uint32_t rx_drops,
                      defense_csa_result_t *result)
{
    if (state == NULL || result == NULL) return false;
    for (size_t i = 0; i < DEFENSE_CSA_PENDING_MAX; ++i) {
        defense_csa_pending_t *p = &state->pending[i];
        if (!p->active) continue;
        bool clock_bad = now_us < p->start_us ||
                         (p->listening && now_us < p->last_us);
        if (p->listening && current_channel == p->target_channel && !clock_bad) {
            uint64_t elapsed = now_us - p->last_us;
            if (UINT64_MAX - p->listened_us < elapsed) p->listened_us = UINT64_MAX;
            else p->listened_us += elapsed;
            p->last_us = now_us;
        } else if (current_channel != p->target_channel) p->listening = false;
        bool deadline = clock_bad || now_us - p->start_us >= DEFENSE_CSA_DEADLINE_US;
        bool complete = p->seen || p->listened_us >= p->min_listen_us;
        if (!deadline && !complete && p->allowed && !p->tune_failed) continue;
        memset(result, 0, sizeof(*result));
        memcpy(result->bssid, p->bssid, 6U);
        result->from_channel = p->from_channel;
        result->target_channel = p->target_channel;
        result->listen_ms = (uint32_t)(p->listened_us / UINT64_C(1000));
        result->rx_drops = rx_drops >= p->drops_at_start ?
            rx_drops - p->drops_at_start : UINT32_MAX;
        result->timestamp_us = now_us;
        if (p->seen) result->kind = DEFENSE_CSA_TARGET_SEEN;
        else if (!clock_bad && p->allowed && !p->tune_failed &&
                 p->listened_us >= p->min_listen_us &&
                 rx_drops == p->drops_at_start)
            result->kind = DEFENSE_CSA_REDIRECT_EMPTY;
        else result->kind = DEFENSE_CSA_UNVERIFIED;
        memset(p, 0, sizeof(*p));
        return true;
    }
    return false;
}
