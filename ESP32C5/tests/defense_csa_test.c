#include "defense_csa.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static defense_csa_state_t state;
static const uint8_t ap[6] = {2, 1, 2, 3, 4, 5};
static const uint8_t other[6] = {4, 1, 2, 3, 4, 5};

static void arm(uint64_t now, bool allowed)
{
    assert(defense_csa_arm(&state, ap, 6, 11, 100, allowed, now, 0));
}

int main(void)
{
    defense_csa_result_t result;
    arm(1000000, true);
    assert(defense_csa_requested_channel(&state) == 11);
    assert(!defense_csa_poll(&state, 6, 1100000, 0, &result));
    defense_csa_tuned(&state, 11, 1100000, true);
    defense_csa_beacon(&state, other, 11);
    assert(!defense_csa_poll(&state, 11, 1250000, 0, &result));
    assert(defense_csa_poll(&state, 11, 1410000, 0, &result));
    assert(result.kind == DEFENSE_CSA_REDIRECT_EMPTY && result.listen_ms == 310);
    assert(result.rx_drops == 0);

    arm(2000000, true);
    defense_csa_tuned(&state, 11, 2000000, true);
    defense_csa_beacon(&state, ap, 11);
    assert(defense_csa_poll(&state, 11, 2010000, 0, &result));
    assert(result.kind == DEFENSE_CSA_TARGET_SEEN);

    arm(3000000, true);
    defense_csa_tuned(&state, 11, 3000000, true);
    assert(defense_csa_poll(&state, 11, 3310000, 1, &result));
    assert(result.kind == DEFENSE_CSA_UNVERIFIED && result.rx_drops == 1);

    arm(4000000, true);
    defense_csa_tuned(&state, 11, 4000000, false);
    assert(defense_csa_poll(&state, 6, 4000001, 0, &result));
    assert(result.kind == DEFENSE_CSA_UNVERIFIED && result.listen_ms == 0);

    arm(5000000, false);
    assert(defense_csa_requested_channel(&state) == 0);
    assert(defense_csa_poll(&state, 6, 5000001, 0, &result));
    assert(result.kind == DEFENSE_CSA_UNVERIFIED);

    arm(6000000, true);
    defense_csa_tuned(&state, 11, 6000000, true);
    arm(6100000, true); /* repeat resets the coverage window */
    assert(!defense_csa_poll(&state, 11, 6300000, 0, &result));
    defense_csa_tuned(&state, 11, 6300000, true);
    assert(defense_csa_poll(&state, 11, 6610000, 0, &result));
    assert(result.kind == DEFENSE_CSA_REDIRECT_EMPTY);

    arm(UINT64_MAX - 1000, true);
    defense_csa_tuned(&state, 11, UINT64_MAX - 1000, true);
    assert(defense_csa_poll(&state, 11, 500, 0, &result));
    assert(result.kind == DEFENSE_CSA_UNVERIFIED);

    arm(7000000, true);
    defense_csa_reset(&state); /* stop: no negative verdict */
    assert(!defense_csa_poll(&state, 11, 8000000, 0, &result));
    for (size_t i = 0; i < DEFENSE_CSA_PENDING_MAX; ++i) {
        uint8_t id[6] = {2, (uint8_t)i, 2, 3, 4, 5};
        assert(defense_csa_arm(&state, id, 6, 11, 100, true, 9000000, 0));
    }
    assert(!defense_csa_arm(&state, (uint8_t[6]){6, 1, 2, 3, 4, 5},
                            6, 11, 100, true, 9000000, 0));
    assert(state.capacity_drops == 1);
    puts("PASS: CSA target coverage and uncertainty");
    return 0;
}
