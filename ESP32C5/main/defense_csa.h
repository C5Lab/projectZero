#ifndef DEFENSE_CSA_H
#define DEFENSE_CSA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DEFENSE_CSA_PENDING_MAX 8U
#define DEFENSE_CSA_MIN_LISTEN_US UINT64_C(300000)
#define DEFENSE_CSA_DEADLINE_US UINT64_C(2500000)

typedef enum {
    DEFENSE_CSA_NO_RESULT = 0,
    DEFENSE_CSA_TARGET_SEEN,
    DEFENSE_CSA_REDIRECT_EMPTY,
    DEFENSE_CSA_UNVERIFIED
} defense_csa_result_kind_t;

typedef struct {
    defense_csa_result_kind_t kind;
    uint8_t bssid[6];
    uint8_t from_channel, target_channel;
    uint32_t listen_ms, rx_drops;
    uint64_t timestamp_us;
} defense_csa_result_t;

typedef struct {
    bool active, allowed, listening, seen, tune_failed;
    uint8_t bssid[6];
    uint8_t from_channel, target_channel;
    uint64_t start_us, last_us, listened_us, min_listen_us;
    uint32_t drops_at_start;
} defense_csa_pending_t;

typedef struct {
    defense_csa_pending_t pending[DEFENSE_CSA_PENDING_MAX];
    uint32_t capacity_drops;
} defense_csa_state_t;

void defense_csa_reset(defense_csa_state_t *state);
/* A repeated CSA for the same BSSID replaces its pending observation. */
bool defense_csa_arm(defense_csa_state_t *state, const uint8_t bssid[6],
                     uint8_t from, uint8_t target, uint16_t interval_tu,
                     bool allowed, uint64_t now_us, uint32_t rx_drops);
uint8_t defense_csa_requested_channel(const defense_csa_state_t *state);
void defense_csa_tuned(defense_csa_state_t *state, uint8_t channel,
                       uint64_t now_us, bool success);
void defense_csa_beacon(defense_csa_state_t *state, const uint8_t bssid[6],
                        uint8_t channel);
/* Worker-poll accounting uses elapsed monotonic time only while tuned to TO.
 * One result per call; stop simply resets without a missing-beacon verdict. */
bool defense_csa_poll(defense_csa_state_t *state, uint8_t current_channel,
                      uint64_t now_us, uint32_t rx_drops,
                      defense_csa_result_t *result);

#endif
