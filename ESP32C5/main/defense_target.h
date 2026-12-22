/* SPDX-FileCopyrightText: 2026 JanOS contributors */
/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DEFENSE_TARGET_H
#define DEFENSE_TARGET_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* One session-owned AP snapshot. A zero BSSID denotes a channel-only entry. */
typedef struct {
    uint8_t bssid[6];
    uint8_t channel;
    uint8_t ssid[32];
    uint8_t ssid_len;
    bool wpa2_psk_ccmp;
} defense_target_t;

#endif
