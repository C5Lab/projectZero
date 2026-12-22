#include "defense_core.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static defense_core_t core;

static size_t test_beacon(uint8_t *raw, uint8_t advertised_channel)
{
    memset(raw, 0, 48);
    raw[0] = 0x80;
    raw[10] = raw[16] = 2;
    raw[36] = 0; raw[37] = 4;
    memcpy(raw + 38, "Test", 4);
    if (advertised_channel == 0) return 42;
    raw[42] = 3; raw[43] = 1; raw[44] = advertised_channel;
    return 45;
}

static void trust_channel_uses_advertisement(void)
{
    defense_core_init(&core);
    wifi_security_decoded_t beacon = {0};
    beacon.kind = WIFI_SEC_FRAME_MGMT;
    beacon.subtype = 8;
    beacon.bssid[0] = 2;
    uint8_t raw[48];
    defense_alert_t alerts[4] = {0};
    size_t len = test_beacon(raw, 2);
    assert(defense_core_observe(&core, raw, len, &beacon, false, 2, -40,
                                1000000, alerts, 4) == 0);
    /* A beacon from CH2 can be captured while tuned to overlapping CH3. */
    assert(defense_core_observe(&core, raw, len, &beacon, false, 3, -45,
                                2000000, alerts, 4) == 0);
    assert(core.status.alerts[DEFENSE_SOURCE_TRUST] == 0);
    len = test_beacon(raw, 3);
    assert(defense_core_observe(&core, raw, len, &beacon, false, 2, -45,
                                3000000, alerts, 4) == 1);
    assert(strcmp(alerts[0].type, "trust_drift") == 0);
    assert(alerts[0].channel == 3);
    assert(core.status.alerts[DEFENSE_SOURCE_TRUST] == 1);

    defense_core_init(&core);
    len = test_beacon(raw, 0);
    assert(defense_core_observe(&core, raw, len, &beacon, false, 2, -40,
                                1000000, alerts, 4) == 0);
    assert(defense_core_observe(&core, raw, len, &beacon, false, 3, -45,
                                2000000, alerts, 4) == 0);
    assert(core.status.alerts[DEFENSE_SOURCE_TRUST] == 0);
}

int main(void)
{
    trust_channel_uses_advertisement();
    defense_core_init(&core);
    wifi_security_decoded_t frame = {0};
    frame.kind = WIFI_SEC_FRAME_MGMT;
    frame.subtype = 0x0c;
    frame.bssid[0] = 2;
    defense_alert_t alerts[4] = {0};
    assert(defense_core_observe(&core, NULL, 0, &frame, false, 6, -40,
                                1000000, alerts, 4) == 0);
    assert(defense_core_observe(&core, NULL, 0, &frame, false, 6, -40,
                                2000000, alerts, 4) == 0);
    assert(defense_core_observe(&core, NULL, 0, &frame, false, 6, -40,
                                3000000, alerts, 4) == 1);
    assert(alerts[0].alert && strcmp(alerts[0].type, "deauth_flood") == 0);
    assert(core.status.alerts[DEFENSE_SOURCE_DEAUTH] == 1);
    char line[DEFENSE_LINE_MAX];
    assert(defense_format_line(line, sizeof(line), &alerts[0]) > 0);
    assert(strstr(line, "[DEFENSE] ALERT SOURCE=deauth TYPE=deauth_flood"));
    assert(defense_format_status(line, sizeof(line), &core.status) > 0);
    assert(strstr(line, "DEAUTH=1/0"));
    memset(&core.status, 0xff, sizeof(core.status));
    core.status.running = true;
    core.status.stopping = true;
    assert(defense_format_status(line, sizeof(line), &core.status) > 0);
    assert(strstr(line, "TUNE_FAIL=4294967295"));
    defense_core_init(&core);
    uint8_t auth_body[8] = {3, 0, 1, 0, 0, 0, 18, 0};
    wifi_security_decoded_t auth = {0};
    auth.kind = WIFI_SEC_FRAME_AUTH;
    auth.bssid[0] = 2;
    auth.station[0] = 4;
    auth.addr1[0] = 2;
    auth.addr2[0] = 4;
    auth.addr3[0] = 2;
    auth.body = auth_body;
    auth.body_len = sizeof(auth_body);
    bool flood = false;
    for (unsigned i = 0; i < 12; ++i) {
        auth.sequence = (uint16_t)i;
        size_t count = defense_core_observe(&core, NULL, 0, &auth, false,
            6, -40, 1000000 + i * 100000, alerts, 4);
        for (size_t j = 0; j < count; ++j)
            if (strcmp(alerts[j].type, "sae_commit_flood") == 0) flood = true;
    }
    assert(flood && core.status.sae_commit_ps_x10 != 0);
    assert(core.status.alerts[DEFENSE_SOURCE_SAE] >= 1);
    puts("PASS: defense core deauth and output");
    return 0;
}
