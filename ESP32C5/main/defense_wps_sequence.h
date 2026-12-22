#ifndef DEFENSE_WPS_SEQUENCE_H
#define DEFENSE_WPS_SEQUENCE_H

#include "wifi_shield_wps.h"

#define DEFENSE_WPS_PAIR_MAX 16U
#define DEFENSE_WPS_WINDOW_US UINT64_C(60000000)
#define DEFENSE_WPS_FAILURE_THRESHOLD 3U

typedef struct {
    bool active, have_last, reported;
    uint8_t bssid[6], station[6];
    uint8_t stage, failures;
    uint8_t last_eap_id;
    uint32_t last_hash;
    wps_guard_direction_t last_direction;
    wifi_shield_wps_message_t last_message;
    uint64_t window_start_us, last_seen_us;
} defense_wps_pair_t;

typedef struct {
    defense_wps_pair_t pairs[DEFENSE_WPS_PAIR_MAX];
    uint32_t capacity_drops;
} defense_wps_sequence_t;

void defense_wps_sequence_reset(defense_wps_sequence_t *state);
void defense_wps_sequence_expire(defense_wps_sequence_t *state,
                                 uint64_t now_us);
/* True only after three distinct, complete M1-M4/NACK failures for a pair.
 * This is a PIN-attempt suspicion, not evidence of Pixie Dust or compromise. */
bool defense_wps_sequence_observe(defense_wps_sequence_t *state,
                                   const wps_guard_fragment_t *fragment,
                                   wifi_shield_wps_message_t message);

#endif
