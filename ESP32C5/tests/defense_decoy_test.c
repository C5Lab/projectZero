#include "defense_decoy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static defense_decoy_state_t state;
static const uint8_t ap[6] = {2, 1, 2, 3, 4, 5};
static const uint8_t sta[6] = {4, 6, 7, 8, 9, 10};

static bool take(uint64_t now, bool active, bool only, bool wpa2,
                 const uint8_t bssid[6], uint8_t channel)
{
    defense_decoy_request_t request;
    bool result = defense_decoy_take(&state, active, only, wpa2, bssid,
                                     channel, now, &request);
    if (result) {
        assert(memcmp(request.bssid, ap, 6) == 0);
        assert(memcmp(request.station, sta, 6) == 0);
        assert(request.channel == 6);
    }
    return result;
}

int main(void)
{
    defense_decoy_deauth(&state, ap, 6, 1000000);
    defense_decoy_m1(&state, ap, sta, 6, 1500000);
    assert(!take(1500000, true, true, true, ap, 6)); /* one deauth */
    defense_decoy_deauth(&state, ap, 6, 1600000);
    defense_decoy_deauth(&state, ap, 6, 1700000);
    assert(!take(1700000, true, true, true, ap, 6)); /* burst ignored */
    defense_decoy_deauth(&state, ap, 6, 2500000);
    defense_decoy_deauth(&state, ap, 6, 4000000);
    assert(!take(4000000, false, true, true, ap, 6));
    assert(!take(4000000, true, false, true, ap, 6));
    assert(!take(4000000, true, true, false, ap, 6));
    assert(!take(4000000, true, true, true,
                 (uint8_t[6]){6, 1, 2, 3, 4, 5}, 6));
    assert(!take(4000000, true, true, true, ap, 11));
    assert(take(4000000, true, true, true, ap, 6));
    assert(state.attempts == 1);
    assert(!take(4000001, true, true, true, ap, 6));
    defense_decoy_deauth(&state, ap, 6, 5000000);
    defense_decoy_deauth(&state, ap, 6, 6200000);
    defense_decoy_deauth(&state, ap, 6, 7400000);
    defense_decoy_m1(&state, ap, sta, 6, 7500000);
    assert(!take(7500000, true, true, true, ap, 6)); /* cooldown */
    defense_decoy_deauth(&state, ap, 6, 65000000);
    defense_decoy_deauth(&state, ap, 6, 66200000);
    defense_decoy_deauth(&state, ap, 6, 67400000);
    defense_decoy_m1(&state, ap, sta, 6, 67500000);
    assert(take(67500000, true, true, true, ap, 6));
    assert(state.attempts == 2);
    defense_decoy_deauth(&state, ap, 6, 130000000);
    defense_decoy_deauth(&state, ap, 6, 131200000);
    defense_decoy_deauth(&state, ap, 6, 132400000);
    defense_decoy_m1(&state, ap, sta, 6, 132500000);
    assert(!take(132500000, true, true, true, ap, 6)); /* session limit */
    defense_decoy_reset(&state);
    assert(!take(132500000, true, true, true, ap, 6)); /* stop */
    puts("PASS: decoy gate cadence limits and stop");
    return 0;
}
