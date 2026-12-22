/* SPDX-FileCopyrightText: 2026 JanOS contributors */
/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DEFENSE_H
#define DEFENSE_H

#include "defense_core.h"
#include "wifi_security_runtime.h"
#include "defense_target.h"

#define DEFENSE_SCAN_TIMEOUT_MS 250U
#define DEFENSE_OUTPUT_TIMEOUT_MS 250U
/* Dwell per channel before the hop manager advances, in microseconds. */
#define DEFENSE_HOP_DWELL_US UINT64_C(300000)

/* Runtime hooks mirror the wps_guard/sae_guard pattern: all contexts have
 * static lifetime and are supplied by the platform adapter in main.c. The
 * foundation (one security_worker, one promiscuous callback, one lease) is
 * shared; `defense` only adds a channel-hop tune and the detector consume. */
typedef struct {
    void *context;
    void (*enter)(void *context);
    void (*leave)(void *context);
    bool (*scan_snapshot)(void *context, bool only, defense_target_t **targets,
                          size_t *count);
    void (*scan_release)(void *context, defense_target_t *targets,
                         size_t count);
    uint64_t (*monotonic_us)(void *context);
    void (*status_snapshot)(void *context,
                            wifi_security_runtime_status_t *status);
    /* Tune the shared radio to `channel` from the worker-poll context. */
    bool (*hop_channel)(void *context, uint8_t channel);
    /* Worker-only raw non-QoS EAPOL decoy attempt on the selected channel. */
    bool (*transmit_decoy)(void *context, const uint8_t bssid[6],
                           const uint8_t station[6], uint8_t channel);
    wifi_security_session_result_t (*start)(
        void *context, const defense_target_t *targets, size_t count,
        const wifi_security_session_config_t *config);
    bool (*stop)(void *context, uint32_t timeout_ms);
} defense_runtime_hooks_t;

typedef struct {
    void *context;
    bool (*enter)(void *context, uint32_t timeout_ms);
    void (*leave)(void *context);
    bool (*write)(void *context, const char *line, size_t length);
    void (*complete)(void *context, bool accepted);
    bool (*idle)(void *context);
} defense_output_hooks_t;

/* core_storage must point to caller-owned storage of at least
 * sizeof(defense_core_t), with static lifetime (production: PSRAM). The
 * detector tables are large and must not live in scarce internal DRAM. */
bool defense_init(const defense_runtime_hooks_t *runtime_hooks,
                  const defense_output_hooks_t *output_hooks,
                  defense_core_t *core_storage);
int defense_command(int argc, char **argv);
bool defense_busy(void);
bool defense_stop(uint32_t timeout_ms);
void defense_report_output_failure(void);

#endif
