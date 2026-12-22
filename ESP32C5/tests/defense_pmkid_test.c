#include "defense_pmkid.h"
#include "pmkid_fixtures.h"
#include <assert.h>
#include <stdio.h>

static defense_pmkid_state_t state;
static uint8_t frame[512];

static bool parse(size_t length, uint64_t now, defense_pmkid_observation_t *out)
{
    wifi_security_decoded_t decoded;
    assert(wifi_security_decode(frame, length, &decoded));
    return defense_pmkid_parse(frame, length, &decoded, 6, now, out);
}

int main(void)
{
    defense_pmkid_observation_t m1, m2;
    defense_pmkid_result_t result;
    size_t n = make_key(frame, 0, 0);
    assert(!parse(n, 1000000, &m1));
    n = make_key(frame, 0, 1);
    assert(parse(n, 1000000, &m1) && m1.message == DEFENSE_PMKID_M1);
    assert(defense_pmkid_observe(&state, &m1, 6, 0));
    assert(!defense_pmkid_observe(&state, &m1, 6, 0)); /* M1 retry */
    assert(!defense_pmkid_poll(&state, 6, 2000000, 0, &result));
    assert(defense_pmkid_poll(&state, 6, 3000000, 0, &result));
    assert(result.kind == DEFENSE_PMKID_HALF_HANDSHAKE);
    assert(result.listen_ms == 2000 && result.rx_drops == 0);

    defense_pmkid_reset(&state);
    n = make_key(frame, 0, 1);
    assert(parse(n, 4000000, &m1));
    assert(defense_pmkid_observe(&state, &m1, 6, 0));
    n = make_key(frame, 0, 0);
    frame[1] = 1; /* STA -> AP */
    memcpy(frame + 4, test_ap, 6);
    memcpy(frame + 10, test_sta, 6);
    uint8_t *key = frame + 24 + 8 + 4;
    key[1] = 1; key[2] = 0x0a; /* pairwise + MIC, no ACK */
    assert(parse(n, 4500000, &m2) && m2.message == DEFENSE_PMKID_M2);
    assert(defense_pmkid_observe(&state, &m2, 6, 0));
    assert(defense_pmkid_poll(&state, 6, 4500000, 0, &result));
    assert(result.kind == DEFENSE_PMKID_M2_SEEN);

    defense_pmkid_reset(&state);
    assert(defense_pmkid_observe(&state, &m1, 6, 0));
    assert(defense_pmkid_poll(&state, 6, 6000000, 1, &result));
    assert(result.kind == DEFENSE_PMKID_UNVERIFIED && result.rx_drops == 1);
    assert(defense_pmkid_observe(&state, &m1, 6, 0));
    assert(defense_pmkid_poll(&state, 11, 5000000, 0, &result));
    assert(result.kind == DEFENSE_PMKID_UNVERIFIED);
    assert(!defense_pmkid_poll(&state, 6, 7000000, 0, &result));

    assert(defense_pmkid_observe(&state, &m1, 6, 0));
    m2.replay[0] = 1;
    assert(!defense_pmkid_observe(&state, &m2, 6, 0));
    assert(defense_pmkid_poll(&state, 6, 6000000, 0, &result));
    assert(result.kind == DEFENSE_PMKID_HALF_HANDSHAKE);
    defense_pmkid_reset(&state);
    assert(defense_pmkid_observe(&state, &m1, 6, 0));
    m2.replay[0] = 0;
    m2.timestamp_us = 7000000; /* M2 outside the correlation window */
    assert(!defense_pmkid_observe(&state, &m2, 6, 0));
    assert(defense_pmkid_poll(&state, 6, 7000000, 0, &result));
    assert(result.kind == DEFENSE_PMKID_HALF_HANDSHAKE);

    n = make_key(frame, 0, 1);
    key = frame + 24 + 8 + 4;
    key[1] |= 0x10; /* encrypted key data is not M1 evidence */
    assert(!parse(n, 8000000, &m1));
    defense_pmkid_reset(&state); /* stop: no negative verdict */
    assert(!defense_pmkid_poll(&state, 6, 9000000, 0, &result));
    puts("PASS: PMKID M1/M2 coverage and uncertainty");
    return 0;
}
