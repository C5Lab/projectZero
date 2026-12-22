#include "defense_core.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static defense_core_t core;

static size_t beacon(uint8_t *frame, const uint8_t bssid[6],
                     const uint8_t *ssid, size_t length)
{
    memset(frame, 0, 70);
    frame[0] = 0x80;
    memset(frame + 4, 0xff, 6);
    memcpy(frame + 10, bssid, 6);
    memcpy(frame + 16, bssid, 6);
    frame[36] = 0;
    frame[37] = (uint8_t)length;
    memcpy(frame + 38, ssid, length);
    return 38 + length;
}

static bool suspect(const uint8_t bssid[6], const uint8_t *ssid, size_t length)
{
    uint8_t frame[70];
    size_t n = beacon(frame, bssid, ssid, length);
    defense_alert_t alert;
    size_t count = defense_core_observe_twin(&core, frame, n, 6, 1000000,
                                             &alert, 1);
    if (count) {
        assert(alert.alert && alert.source == DEFENSE_SOURCE_TWIN);
        assert(strcmp(alert.type, "evil_twin_suspect") == 0);
    }
    return count == 1;
}

int main(void)
{
    const uint8_t trusted_bssid[6] = {2, 1, 2, 3, 4, 5};
    defense_target_t trusted = {0};
    memcpy(trusted.bssid, trusted_bssid, 6);
    memcpy(trusted.ssid, "C5Lab", 5);
    trusted.ssid_len = 5;
    defense_core_init(&core);
    assert(!suspect((uint8_t[6]){4, 1, 2, 3, 4, 5},
                    (const uint8_t *)"C5Lab", 5)); /* no implicit trust */
    assert(defense_core_set_trusted(&core, &trusted, 1));
    assert(!suspect(trusted_bssid, (const uint8_t *)"C5Lab", 5));
    const uint8_t exact[6] = {4, 1, 2, 3, 4, 5};
    assert(suspect(exact, (const uint8_t *)"C5Lab", 5));
    assert(!suspect(exact, (const uint8_t *)"C5Lab", 5));
    assert(suspect((uint8_t[6]){6, 1, 2, 3, 4, 5},
                   (const uint8_t *)"C5Lab ", 6));
    assert(suspect((uint8_t[6]){8, 1, 2, 3, 4, 5},
                   (const uint8_t *)"C5\xe2\x80\x8bLab", 8));
    assert(suspect((uint8_t[6]){10, 1, 2, 3, 4, 5},
                   (const uint8_t *)"C5Lac", 5));
    assert(!suspect((uint8_t[6]){12, 1, 2, 3, 4, 5},
                    (const uint8_t *)"Foreign", 7));
    assert(!suspect((uint8_t[6]){14, 1, 2, 3, 4, 5},
                    (const uint8_t *)"C5\xffLab", 6));
    defense_target_t table[DEFENSE_TWIN_MAX] = {0};
    for (size_t i = 0; i < DEFENSE_TWIN_MAX; ++i) {
        table[i].bssid[0] = 2;
        table[i].bssid[1] = (uint8_t)i;
        memcpy(table[i].ssid, "C5Lab", 5);
        table[i].ssid_len = 5;
    }
    assert(defense_core_set_trusted(&core, table, DEFENSE_TWIN_MAX));
    assert(!defense_core_set_trusted(&core, table, DEFENSE_TWIN_MAX + 1));
    assert(suspect((uint8_t[6]){16, 1, 2, 3, 4, 5},
                   (const uint8_t *)"C5Lab", 5));
    assert(core.status.alerts[DEFENSE_SOURCE_TWIN] == 5);
    puts("PASS: trusted twin suspicion and bounded normalization");
    return 0;
}
