#include "defense_pmkid.h"

#include <string.h>

#include "pmkid_parser.h"

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8U) | p[1]);
}

static bool unicast(const uint8_t address[6])
{
    uint8_t any = 0U;
    for (size_t i = 0; i < 6U; ++i) any |= address[i];
    return any != 0U && (address[0] & 1U) == 0U;
}

typedef struct {
    const uint8_t *bssid, *station;
    bool matched;
} pmkid_match_t;

static void match_pmkid(const pmkid_identity_t *identity,
                        const uint8_t pmkid[16], void *context)
{
    (void)pmkid;
    pmkid_match_t *match = context;
    if (memcmp(identity->bssid, match->bssid, 6U) == 0 &&
        memcmp(identity->client, match->station, 6U) == 0)
        match->matched = true;
}

bool defense_pmkid_parse(const uint8_t *frame, size_t length,
                          const wifi_security_decoded_t *decoded,
                          uint8_t channel, uint64_t now_us,
                          defense_pmkid_observation_t *out)
{
    if (out == NULL) return false;
    memset(out, 0, sizeof(*out));
    if (frame == NULL || decoded == NULL ||
        decoded->kind != WIFI_SEC_FRAME_EAPOL || decoded->protected_frame ||
        decoded->eapol == NULL || decoded->eapol_len < 99U ||
        channel == 0U || !unicast(decoded->station) ||
        !unicast(decoded->bssid)) return false;
    const uint8_t *e = decoded->eapol;
    size_t body = be16(e + 2);
    if (e[1] != 3U || body < 95U || body != decoded->eapol_len - 4U)
        return false;
    const uint8_t *key = e + 4;
    if (key[0] != 2U || be16(key + 93) != body - 95U) return false;
    uint16_t info = be16(key + 1);
    /* Pairwise, no encrypted key data, install, secure, error or request. */
    if ((info & 0x0008U) == 0U || (info & 0x1e40U) != 0U)
        return false;
    bool m1 = decoded->from_ds && !decoded->to_ds &&
              (info & 0x0080U) != 0U && (info & 0x0100U) == 0U;
    bool m2 = decoded->to_ds && !decoded->from_ds &&
              (info & 0x0080U) == 0U && (info & 0x0100U) != 0U;
    if (m1 == m2) return false;
    if (m1) {
        pmkid_match_t match = {.bssid = decoded->bssid,
                               .station = decoded->station};
        if (pmkid_parse_frame(frame, length, match_pmkid, &match) == 0U ||
            !match.matched) return false;
    }
    out->message = m1 ? DEFENSE_PMKID_M1 : DEFENSE_PMKID_M2;
    memcpy(out->bssid, decoded->bssid, 6U);
    memcpy(out->station, decoded->station, 6U);
    memcpy(out->replay, key + 5, 8U);
    out->channel = channel;
    out->timestamp_us = now_us;
    return true;
}

void defense_pmkid_reset(defense_pmkid_state_t *state)
{
    if (state != NULL) memset(state, 0, sizeof(*state));
}

void defense_pmkid_invalidate_coverage(defense_pmkid_state_t *state)
{
    if (state == NULL) return;
    for (size_t i = 0; i < DEFENSE_PMKID_SLOTS; ++i)
        if (state->pending[i].active) state->pending[i].broken = true;
}

bool defense_pmkid_observe(defense_pmkid_state_t *state,
                            const defense_pmkid_observation_t *obs,
                            uint8_t current_channel, uint32_t rx_drops)
{
    if (state == NULL || obs == NULL || obs->channel == 0U) return false;
    if (obs->message == DEFENSE_PMKID_M2) {
        for (size_t i = 0; i < DEFENSE_PMKID_SLOTS; ++i) {
            defense_pmkid_pending_t *p = &state->pending[i];
            if (p->active && p->channel == obs->channel &&
                memcmp(p->bssid, obs->bssid, 6U) == 0 &&
                memcmp(p->station, obs->station, 6U) == 0 &&
                memcmp(p->replay, obs->replay, 8U) == 0 &&
                obs->timestamp_us >= p->start_us &&
                obs->timestamp_us - p->start_us <= DEFENSE_PMKID_WINDOW_US) {
                p->m2_seen = true;
                return true;
            }
        }
        return false;
    }
    if (obs->message != DEFENSE_PMKID_M1) return false;
    size_t free_slot = DEFENSE_PMKID_SLOTS;
    for (size_t i = 0; i < DEFENSE_PMKID_SLOTS; ++i) {
        defense_pmkid_pending_t *p = &state->pending[i];
        if (p->active && memcmp(p->bssid, obs->bssid, 6U) == 0 &&
            memcmp(p->station, obs->station, 6U) == 0 &&
            memcmp(p->replay, obs->replay, 8U) == 0) return false;
        if (!p->active && free_slot == DEFENSE_PMKID_SLOTS) free_slot = i;
    }
    if (free_slot == DEFENSE_PMKID_SLOTS) {
        if (state->capacity_drops != UINT32_MAX) ++state->capacity_drops;
        return false;
    }
    defense_pmkid_pending_t *p = &state->pending[free_slot];
    memset(p, 0, sizeof(*p));
    p->active = true;
    p->listening = current_channel == obs->channel;
    p->broken = !p->listening;
    memcpy(p->bssid, obs->bssid, 6U);
    memcpy(p->station, obs->station, 6U);
    memcpy(p->replay, obs->replay, 8U);
    p->channel = obs->channel;
    p->start_us = p->last_us = obs->timestamp_us;
    p->drops_at_start = rx_drops;
    return true;
}

uint8_t defense_pmkid_requested_channel(const defense_pmkid_state_t *state)
{
    if (state == NULL) return 0U;
    for (size_t i = 0; i < DEFENSE_PMKID_SLOTS; ++i)
        if (state->pending[i].active && !state->pending[i].broken &&
            !state->pending[i].m2_seen)
            return state->pending[i].channel;
    return 0U;
}

bool defense_pmkid_poll(defense_pmkid_state_t *state, uint8_t current_channel,
                         uint64_t now_us, uint32_t rx_drops,
                         defense_pmkid_result_t *result)
{
    if (state == NULL || result == NULL) return false;
    for (size_t i = 0; i < DEFENSE_PMKID_SLOTS; ++i) {
        defense_pmkid_pending_t *p = &state->pending[i];
        if (!p->active) continue;
        if (now_us < p->last_us || current_channel != p->channel ||
            rx_drops != p->drops_at_start) p->broken = true;
        if (!p->broken) {
            p->listened_us += now_us - p->last_us;
            p->last_us = now_us;
        }
        bool elapsed = now_us >= p->start_us &&
            now_us - p->start_us >= DEFENSE_PMKID_WINDOW_US;
        if (!p->broken && !p->m2_seen && !elapsed) continue;
        memset(result, 0, sizeof(*result));
        memcpy(result->bssid, p->bssid, 6U);
        memcpy(result->station, p->station, 6U);
        result->channel = p->channel;
        result->listen_ms = (uint32_t)(p->listened_us / UINT64_C(1000));
        result->rx_drops = rx_drops >= p->drops_at_start ?
            rx_drops - p->drops_at_start : UINT32_MAX;
        result->timestamp_us = now_us;
        result->kind = p->m2_seen ? DEFENSE_PMKID_M2_SEEN :
            !p->broken && p->listened_us >= DEFENSE_PMKID_WINDOW_US ?
            DEFENSE_PMKID_HALF_HANDSHAKE : DEFENSE_PMKID_UNVERIFIED;
        memset(p, 0, sizeof(*p));
        return true;
    }
    return false;
}
