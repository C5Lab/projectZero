#include "defense_sae_rate.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static defense_sae_rate_t state;
static sae_guard_observation_t obs;

static defense_sae_rate_kind_t send_at(uint64_t now, uint16_t sequence,
                                       sae_guard_frame_kind_t kind, bool from_ap)
{
    obs.timestamp_us = now;
    obs.sequence = sequence;
    obs.kind = kind;
    obs.from_ap = from_ap;
    uint32_t commit_rate, token_rate;
    defense_sae_rate_kind_t result = defense_sae_rate_observe(
        &state, &obs, &commit_rate, &token_rate);
    if (kind == SAE_GUARD_COMMIT) assert(commit_rate != 0 || result == 0);
    if (kind == SAE_GUARD_ANTI_CLOGGING && from_ap)
        assert(token_rate != 0 || result == 0);
    return result;
}

int main(void)
{
    obs.bssid[0] = 2;
    obs.station[0] = 4;
    for (unsigned i = 0; i < 11; ++i)
        assert(send_at(1000000 + i * 100000, (uint16_t)i,
                       SAE_GUARD_COMMIT, false) == DEFENSE_SAE_RATE_NONE);
    assert(send_at(2100000, 10, SAE_GUARD_COMMIT, false) == DEFENSE_SAE_RATE_NONE);
    assert(send_at(2200000, 11, SAE_GUARD_COMMIT, false) ==
           DEFENSE_SAE_COMMIT_FLOOD);
    assert(send_at(2300000, 12, SAE_GUARD_COMMIT, false) == DEFENSE_SAE_RATE_NONE);
    obs.bssid[1] = 7; /* independent BSSID */
    assert(send_at(2300000, 1, SAE_GUARD_COMMIT, false) == DEFENSE_SAE_RATE_NONE);
    obs.bssid[1] = 0;
    for (unsigned i = 0; i < 6; ++i) {
        defense_sae_rate_kind_t result = send_at(3000000 + i * 100000,
            (uint16_t)(30 + i), SAE_GUARD_ANTI_CLOGGING, true);
        assert(result == (i == 5 ? DEFENSE_SAE_TOKEN_BURST : DEFENSE_SAE_RATE_NONE));
    }
    for (unsigned i = 0; i < 12; ++i)
        assert(send_at(12000000 + i * 100000, (uint16_t)(50 + i),
                       SAE_GUARD_COMMIT, false) == DEFENSE_SAE_RATE_NONE);
    for (unsigned i = 0; i < 11; ++i)
        assert(send_at(33000000 + i * 100000, (uint16_t)(70 + i),
                       SAE_GUARD_COMMIT, false) == DEFENSE_SAE_RATE_NONE);
    assert(send_at(34200000, 81, SAE_GUARD_COMMIT, false) ==
           DEFENSE_SAE_COMMIT_FLOOD);
    /* A gap longer than the window starts a new sample set. */
    assert(send_at(50000000, 99, SAE_GUARD_COMMIT, false) == DEFENSE_SAE_RATE_NONE);
    assert(send_at(49000000, 100, SAE_GUARD_COMMIT, false) == DEFENSE_SAE_RATE_NONE);
    state.rows[0].commits = UINT32_MAX - 1U;
    (void)send_at(50001000, 101, SAE_GUARD_COMMIT, false);
    (void)send_at(50002000, 102, SAE_GUARD_COMMIT, false);
    assert(state.rows[0].commits == UINT32_MAX);
    puts("PASS: SAE Commit and token rates");
    return 0;
}
