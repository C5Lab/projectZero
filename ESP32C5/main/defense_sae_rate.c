#include "defense_sae_rate.h"

#include <string.h>

void defense_sae_rate_reset(defense_sae_rate_t *state)
{
    if (state != NULL) memset(state, 0, sizeof(*state));
}

static uint32_t rate_x10(uint32_t count, uint64_t elapsed_us)
{
    if (elapsed_us < UINT64_C(1000000)) elapsed_us = UINT64_C(1000000);
    uint64_t scaled = (uint64_t)count * UINT64_C(10000000) / elapsed_us;
    return scaled > UINT32_MAX ? UINT32_MAX : (uint32_t)scaled;
}

defense_sae_rate_kind_t defense_sae_rate_observe(
    defense_sae_rate_t *state, const sae_guard_observation_t *observation,
    uint32_t *commit_rate_x10, uint32_t *token_rate_x10)
{
    if (commit_rate_x10 != NULL) *commit_rate_x10 = 0U;
    if (token_rate_x10 != NULL) *token_rate_x10 = 0U;
    if (state == NULL || observation == NULL ||
        (observation->kind != SAE_GUARD_COMMIT &&
         observation->kind != SAE_GUARD_ANTI_CLOGGING) ||
        (observation->kind == SAE_GUARD_ANTI_CLOGGING &&
         !observation->from_ap)) return DEFENSE_SAE_RATE_NONE;
    size_t free_slot = DEFENSE_SAE_RATE_SLOTS;
    size_t found = DEFENSE_SAE_RATE_SLOTS;
    for (size_t i = 0; i < DEFENSE_SAE_RATE_SLOTS; ++i) {
        defense_sae_rate_row_t *row = &state->rows[i];
        if (!row->active) {
            if (free_slot == DEFENSE_SAE_RATE_SLOTS) free_slot = i;
            continue;
        }
        if (row->from_ap == observation->from_ap &&
            memcmp(row->bssid, observation->bssid, 6U) == 0) {
            found = i;
            break;
        }
    }
    if (found == DEFENSE_SAE_RATE_SLOTS) {
        if (free_slot == DEFENSE_SAE_RATE_SLOTS) {
            if (state->capacity_drops != UINT32_MAX) ++state->capacity_drops;
            return DEFENSE_SAE_RATE_NONE;
        }
        found = free_slot;
        defense_sae_rate_row_t *row = &state->rows[found];
        memset(row, 0, sizeof(*row));
        row->active = true;
        row->from_ap = observation->from_ap;
        memcpy(row->bssid, observation->bssid, 6U);
        row->window_start_us = observation->timestamp_us;
    }
    defense_sae_rate_row_t *row = &state->rows[found];
    if (observation->timestamp_us < row->last_seen_us ||
        observation->timestamp_us < row->window_start_us)
        return DEFENSE_SAE_RATE_NONE;
    row->last_seen_us = observation->timestamp_us;
    if (observation->timestamp_us - row->window_start_us >=
        DEFENSE_SAE_RATE_WINDOW_US) {
        row->window_start_us = observation->timestamp_us;
        row->commits = row->tokens = 0U;
        row->recent_count = row->recent_next = 0U;
    }
    for (size_t i = 0; i < row->recent_count; ++i)
        if (row->recent[i].sequence == observation->sequence &&
            row->recent[i].kind == observation->kind &&
            memcmp(row->recent[i].station, observation->station, 6U) == 0)
            return DEFENSE_SAE_RATE_NONE;
    defense_sae_seen_t *seen = &row->recent[row->recent_next];
    memcpy(seen->station, observation->station, 6U);
    seen->sequence = observation->sequence;
    seen->kind = observation->kind;
    row->recent_next = (uint8_t)((row->recent_next + 1U) % DEFENSE_SAE_RECENT);
    if (row->recent_count < DEFENSE_SAE_RECENT) ++row->recent_count;
    uint64_t elapsed = observation->timestamp_us - row->window_start_us;
    if (observation->kind == SAE_GUARD_COMMIT) {
        if (row->commits != UINT32_MAX) ++row->commits;
        if (commit_rate_x10 != NULL)
            *commit_rate_x10 = rate_x10(row->commits, elapsed);
    } else {
        if (row->tokens != UINT32_MAX) ++row->tokens;
        if (token_rate_x10 != NULL)
            *token_rate_x10 = rate_x10(row->tokens, elapsed);
    }
    bool cooldown = row->have_last_report &&
        observation->timestamp_us - row->last_report_us <
        DEFENSE_SAE_RATE_COOLDOWN_US;
    if (cooldown) return DEFENSE_SAE_RATE_NONE;
    defense_sae_rate_kind_t kind = DEFENSE_SAE_RATE_NONE;
    if (observation->kind == SAE_GUARD_COMMIT &&
        row->commits >= DEFENSE_SAE_COMMIT_THRESHOLD)
        kind = DEFENSE_SAE_COMMIT_FLOOD;
    else if (observation->kind == SAE_GUARD_ANTI_CLOGGING &&
             row->tokens >= DEFENSE_SAE_TOKEN_THRESHOLD)
        kind = DEFENSE_SAE_TOKEN_BURST;
    if (kind != DEFENSE_SAE_RATE_NONE) {
        row->have_last_report = true;
        row->last_report_us = observation->timestamp_us;
    }
    return kind;
}
