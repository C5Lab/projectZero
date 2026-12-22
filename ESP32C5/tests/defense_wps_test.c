#include "defense_wps_sequence.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static wifi_shield_wps_table_t parser;
static defense_wps_sequence_t sequence;
static wps_guard_fragment_t fragment;
static uint8_t eap_id;

static bool send(uint8_t type, wps_guard_direction_t direction, uint64_t now)
{
    uint8_t payload[5] = {0x10, 0x22, 0, 1, type};
    fragment.direction = direction;
    fragment.eap_id = ++eap_id;
    fragment.timestamp_us = now;
    fragment.payload_len = 5;
    fragment.payload_hash = (uint32_t)type * 1000U + eap_id;
    wifi_shield_wps_message_t message = wifi_shield_wps_observe(
        &parser, &fragment, payload, sizeof(payload));
    assert(message != WIFI_SHIELD_WPS_UNKNOWN);
    bool result = defense_wps_sequence_observe(&sequence, &fragment, message);
    assert(!defense_wps_sequence_observe(&sequence, &fragment, message));
    return result;
}

int main(void)
{
    fragment.bssid[0] = 2;
    fragment.station[0] = 4;
    fragment.opcode = 4;
    for (unsigned cycle = 0; cycle < 3; ++cycle) {
        uint64_t now = 1000000 + cycle * 1000000;
        assert(!send(4, WPS_GUARD_DIR_AP_TO_STA, now));
        assert(!send(5, WPS_GUARD_DIR_STA_TO_AP, now + 100000));
        assert(!send(7, WPS_GUARD_DIR_AP_TO_STA, now + 200000));
        assert(!send(8, WPS_GUARD_DIR_STA_TO_AP, now + 300000));
        assert(send(14, WPS_GUARD_DIR_AP_TO_STA, now + 400000) == (cycle == 2));
    }
    assert(sequence.pairs[0].failures == 3);
    assert(!send(4, WPS_GUARD_DIR_AP_TO_STA, 5000000));
    assert(!send(5, WPS_GUARD_DIR_STA_TO_AP, 5100000));
    assert(!send(7, WPS_GUARD_DIR_AP_TO_STA, 5200000));
    assert(!send(8, WPS_GUARD_DIR_STA_TO_AP, 5300000));
    assert(!send(14, WPS_GUARD_DIR_AP_TO_STA, 5400000)); /* cooldown */
    defense_wps_sequence_expire(&sequence, 70000000);
    assert(!sequence.pairs[0].active);

    /* A complete M1 assembled from two fragments is classified once. */
    wifi_shield_wps_reset(&parser);
    fragment.flags = 3;
    fragment.length_present = true;
    fragment.more_fragments = true;
    fragment.declared_total = 5;
    fragment.payload_len = 2;
    fragment.eap_id = 90;
    fragment.timestamp_us = 71000000;
    assert(wifi_shield_wps_observe(&parser, &fragment,
           (uint8_t[2]){0x10, 0x22}, 2) == WIFI_SHIELD_WPS_UNKNOWN);
    fragment.flags = 0;
    fragment.length_present = false;
    fragment.more_fragments = false;
    fragment.declared_total = 0;
    fragment.payload_len = 3;
    fragment.eap_id = 91;
    fragment.payload_hash = 91;
    assert(wifi_shield_wps_observe(&parser, &fragment,
           (uint8_t[3]){0, 1, 4}, 3) == WIFI_SHIELD_WPS_M1);
    assert(!defense_wps_sequence_observe(&sequence, &fragment,
                                         WIFI_SHIELD_WPS_M1));
    fragment.payload_len = 4;
    assert(wifi_shield_wps_observe(&parser, &fragment,
           (uint8_t[3]){0, 1, 4}, 3) == WIFI_SHIELD_WPS_UNKNOWN);
    puts("PASS: WSC sequence suspicion and fragmentation");
    return 0;
}
