#ifndef DEFENSE_SAE_RATE_H
#define DEFENSE_SAE_RATE_H

#include "sae_guard_parser.h"

#define DEFENSE_SAE_RATE_SLOTS 16U
#define DEFENSE_SAE_RATE_WINDOW_US UINT64_C(10000000)
#define DEFENSE_SAE_RATE_COOLDOWN_US UINT64_C(30000000)
#define DEFENSE_SAE_COMMIT_THRESHOLD 12U
#define DEFENSE_SAE_TOKEN_THRESHOLD 6U
#define DEFENSE_SAE_RECENT 16U

typedef enum {
    DEFENSE_SAE_RATE_NONE = 0,
    DEFENSE_SAE_COMMIT_FLOOD,
    DEFENSE_SAE_TOKEN_BURST
} defense_sae_rate_kind_t;

typedef struct {
    uint8_t station[6];
    uint16_t sequence;
    sae_guard_frame_kind_t kind;
} defense_sae_seen_t;

typedef struct {
    bool active, from_ap, have_last_report;
    uint8_t bssid[6];
    uint64_t window_start_us, last_seen_us, last_report_us;
    uint32_t commits, tokens;
    defense_sae_seen_t recent[DEFENSE_SAE_RECENT];
    uint8_t recent_count, recent_next;
} defense_sae_rate_row_t;

typedef struct {
    defense_sae_rate_row_t rows[DEFENSE_SAE_RATE_SLOTS];
    uint32_t capacity_drops;
} defense_sae_rate_t;

void defense_sae_rate_reset(defense_sae_rate_t *state);
/* Positive observed rate is a lower bound while hopping. Missing frames never
 * prove a quiet AP. rate_x10 is observed messages/s in tenths, capped. */
defense_sae_rate_kind_t defense_sae_rate_observe(
    defense_sae_rate_t *state, const sae_guard_observation_t *observation,
    uint32_t *commit_rate_x10, uint32_t *token_rate_x10);

#endif
