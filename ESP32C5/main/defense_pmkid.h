#ifndef DEFENSE_PMKID_H
#define DEFENSE_PMKID_H

#include "wifi_security_frame.h"

#define DEFENSE_PMKID_SLOTS 16U
#define DEFENSE_PMKID_WINDOW_US UINT64_C(2000000)

typedef enum {
    DEFENSE_PMKID_NOT_KEY = 0,
    DEFENSE_PMKID_M1,
    DEFENSE_PMKID_M2
} defense_pmkid_message_t;

typedef struct {
    defense_pmkid_message_t message;
    uint8_t bssid[6], station[6], replay[8];
    uint8_t channel;
    uint64_t timestamp_us;
} defense_pmkid_observation_t;

typedef enum {
    DEFENSE_PMKID_NO_RESULT = 0,
    DEFENSE_PMKID_M2_SEEN,
    DEFENSE_PMKID_HALF_HANDSHAKE,
    DEFENSE_PMKID_UNVERIFIED
} defense_pmkid_result_kind_t;

typedef struct {
    defense_pmkid_result_kind_t kind;
    uint8_t bssid[6], station[6], channel;
    uint32_t listen_ms, rx_drops;
    uint64_t timestamp_us;
} defense_pmkid_result_t;

typedef struct {
    bool active, listening, broken, m2_seen;
    uint8_t bssid[6], station[6], replay[8], channel;
    uint64_t start_us, last_us, listened_us;
    uint32_t drops_at_start;
} defense_pmkid_pending_t;

typedef struct {
    defense_pmkid_pending_t pending[DEFENSE_PMKID_SLOTS];
    uint32_t capacity_drops;
} defense_pmkid_state_t;

/* Uses public pmkid_parse_frame() for PMKID evidence, then checks EAPOL-Key
 * direction/flags and replay. Protected, truncated or ambiguous frames fail. */
bool defense_pmkid_parse(const uint8_t *frame, size_t length,
                          const wifi_security_decoded_t *decoded,
                          uint8_t channel, uint64_t now_us,
                          defense_pmkid_observation_t *out);
void defense_pmkid_reset(defense_pmkid_state_t *state);
void defense_pmkid_invalidate_coverage(defense_pmkid_state_t *state);
bool defense_pmkid_observe(defense_pmkid_state_t *state,
                            const defense_pmkid_observation_t *observation,
                            uint8_t current_channel, uint32_t rx_drops);
uint8_t defense_pmkid_requested_channel(const defense_pmkid_state_t *state);
bool defense_pmkid_poll(defense_pmkid_state_t *state, uint8_t current_channel,
                         uint64_t now_us, uint32_t rx_drops,
                         defense_pmkid_result_t *result);

#endif
