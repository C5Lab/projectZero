#ifndef DEFENSE_DECOY_H
#define DEFENSE_DECOY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DEFENSE_DECOY_SLOTS 16U
#define DEFENSE_DECOY_MAX_ATTEMPTS 2U
#define DEFENSE_DECOY_CADENCE_MIN_US UINT64_C(1000000)
#define DEFENSE_DECOY_CADENCE_MAX_US UINT64_C(5000000)
#define DEFENSE_DECOY_CORRELATION_US UINT64_C(5000000)
#define DEFENSE_DECOY_COOLDOWN_US UINT64_C(60000000)

typedef struct {
    uint8_t bssid[6], station[6], channel;
} defense_decoy_request_t;

typedef struct {
    bool used, have_m1, have_attempt;
    uint8_t bssid[6], station[6], channel;
    uint8_t cadence_count, attempts;
    uint64_t cadence_first_us, cadence_last_us, m1_us, last_attempt_us;
} defense_decoy_row_t;

typedef struct {
    defense_decoy_row_t rows[DEFENSE_DECOY_SLOTS];
    uint32_t attempts, capacity_drops;
} defense_decoy_state_t;

void defense_decoy_reset(defense_decoy_state_t *state);
/* A burst below one second is ignored. Three spaced observations within ten
 * seconds plus PMKID/M1 of the same BSSID are required. */
void defense_decoy_deauth(defense_decoy_state_t *state,
                           const uint8_t bssid[6], uint8_t channel,
                           uint64_t now_us);
void defense_decoy_m1(defense_decoy_state_t *state,
                       const uint8_t bssid[6], const uint8_t station[6],
                       uint8_t channel, uint64_t now_us);
/* Worker-only gate. A true result reserves one TX attempt and cooldown before
 * the platform hook is called. No RX callback transmits. */
bool defense_decoy_take(defense_decoy_state_t *state, bool active, bool only,
                         bool wpa2_psk_ccmp, const uint8_t selected_bssid[6],
                         uint8_t current_channel, uint64_t now_us,
                         defense_decoy_request_t *out);

#endif
