#include "defense.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pmkid_fixtures.h"

static defense_core_t core;
static wifi_security_runtime_status_t runtime_status;
static wifi_security_session_config_t session_config;
static unsigned started, stopped, released;
static bool fail_stop;
static bool scan_available;
static bool fail_tune;
static bool fail_initial_tune;
static uint64_t clock_us = 1000000;
static unsigned tune_calls;
static unsigned tx_calls;
static char output[1024];
static size_t output_len;

void defense_core_init(defense_core_t *p) { memset(p, 0, sizeof(*p)); }
void defense_core_reset(defense_core_t *p) { defense_core_init(p); }
void defense_core_get_status(const defense_core_t *p, defense_status_t *s) { *s = p->status; }
void defense_core_csa_verdict(defense_core_t *p, const defense_csa_result_t *r,
                              defense_alert_t *out)
{ (void)p; (void)r; (void)out; }
void defense_core_pmkid_verdict(defense_core_t *p, const defense_pmkid_result_t *r,
                                defense_alert_t *out)
{ memset(out, 0, sizeof(*out)); out->source = DEFENSE_SOURCE_PMKID;
  out->alert = r->kind == DEFENSE_PMKID_HALF_HANDSHAKE;
  out->type = out->alert ? "pmkid_half_handshake" : "pmkid_unverified";
  if (out->alert) ++p->status.alerts[DEFENSE_SOURCE_PMKID]; }
bool defense_core_set_trusted(defense_core_t *p, const defense_target_t *t, size_t n)
{ (void)p; (void)t; (void)n; return true; }
size_t defense_core_observe_twin(defense_core_t *p, const uint8_t *f, size_t n,
                                 uint8_t ch, uint64_t now, defense_alert_t *out,
                                 size_t cap)
{ (void)p; (void)f; (void)n; (void)ch; (void)now; (void)out; (void)cap; return 0; }
size_t defense_core_observe(defense_core_t *p, const uint8_t *f, size_t n,
                            const wifi_security_decoded_t *d, bool t,
                            uint8_t ch, int8_t rssi, uint64_t now,
                            defense_alert_t *out, size_t cap)
{ (void)p;(void)f;(void)n;(void)d;(void)t;(void)ch;(void)rssi;(void)now;(void)out;(void)cap;return 0; }
size_t defense_core_expire(defense_core_t *p, uint64_t now, defense_alert_t *out, size_t cap)
{ (void)p;(void)now;(void)out;(void)cap;return 0; }
int defense_format_line(char *out, size_t cap, const defense_alert_t *a)
{ return snprintf(out, cap, "[DEFENSE] TYPE=%s\r\n", a->type); }
int defense_format_status(char *out, size_t cap, const defense_status_t *s)
{ return snprintf(out, cap, "[DEFENSE] STATUS RUNNING=%u STOPPING=%u CHANNELS=%u DWELL_MS=%u CH=%u TUNE_FAIL=%u\r\n",
                  s->running, s->stopping, s->hop_channels, s->dwell_ms,
                  s->current_channel, s->tune_failures); }

static void lock(void *ctx) { (void)ctx; }
static void unlock(void *ctx) { (void)ctx; }
static bool snapshot(void *ctx, bool only, defense_target_t **targets, size_t *count)
{
    (void)ctx;
    if (only && !scan_available) return false;
    *targets = calloc(2, sizeof(**targets));
    assert(*targets);
    memcpy((*targets)[0].bssid, test_ap, 6);
    (*targets)[0].channel = 6;
    (*targets)[0].wpa2_psk_ccmp = true;
    (*targets)[1].channel = 11;
    *count = 2;
    return true;
}
static void release(void *ctx, defense_target_t *targets, size_t count)
{ (void)ctx;assert(count == 2);++released;free(targets); }
static uint64_t now_us(void *ctx) { (void)ctx; return clock_us; }
static void status(void *ctx, wifi_security_runtime_status_t *s)
{ (void)ctx;*s = runtime_status; }
static bool hop(void *ctx, uint8_t channel)
{ (void)ctx;assert(channel == 11);++tune_calls;return !fail_tune; }
static bool tx(void *ctx, const uint8_t bssid[6], const uint8_t station[6],
               uint8_t channel)
{ (void)ctx; assert(memcmp(bssid, test_ap, 6) == 0);
  assert(memcmp(station, test_sta, 6) == 0);
  assert(channel == 6); ++tx_calls; return false; }
static wifi_security_session_result_t start(void *ctx, const defense_target_t *targets,
                                            size_t count, const wifi_security_session_config_t *config)
{
    (void)ctx;assert(targets && count == (scan_available ? 1U : 0U));
    assert(config->module == WIFI_SECURITY_MODULE_DEFENSE);
    assert(config->validate(config->context));
    if (fail_initial_tune) {
        config->wipe(config->context);
        return WIFI_SECURITY_SESSION_CHANNEL_FAILED;
    }
    session_config = *config;
    runtime_status.module = WIFI_SECURITY_MODULE_DEFENSE;
    runtime_status.generation++;
    runtime_status.running = true;
    ++started;
    return WIFI_SECURITY_SESSION_OK;
}
static bool stop(void *ctx, uint32_t timeout)
{
    (void)ctx;assert(timeout == 5000);++stopped;
    if (fail_stop) return false;
    runtime_status.running = false;
    session_config.wipe(session_config.context);
    memset(&session_config, 0, sizeof(session_config));
    return true;
}
static bool output_enter(void *ctx, uint32_t timeout)
{ (void)ctx;assert(timeout == DEFENSE_OUTPUT_TIMEOUT_MS);return true; }
static bool write_line(void *ctx, const char *line, size_t length)
{ (void)ctx;assert(output_len + length < sizeof(output));memcpy(output + output_len, line, length);output_len += length;output[output_len] = 0;return true; }
static void complete(void *ctx, bool ok) { (void)ctx;assert(ok); }
static bool idle(void *ctx) { (void)ctx;return true; }

int main(void)
{
    defense_runtime_hooks_t r = {.enter=lock,.leave=unlock,.scan_snapshot=snapshot,
        .scan_release=release,.monotonic_us=now_us,.status_snapshot=status,
        .hop_channel=hop,.transmit_decoy=tx,.start=start,.stop=stop};
    defense_output_hooks_t o = {.enter=output_enter,.leave=unlock,.write=write_line,
        .complete=complete,.idle=idle};
    assert(defense_init(&r, &o, &core));
    char *start_argv[] = {"defense", "start"};
    char *status_argv[] = {"defense", "status"};
    assert(defense_command(2, start_argv) == 0);
    assert(started == 1 && session_config.wipe && defense_busy());
    assert(strstr(output, "[DEFENSE] ARMED TARGETS=0 ONLY=0 ACTIVE=0"));
    assert(defense_command(2, status_argv) == 0);
    assert(strstr(output, "STATUS RUNNING=1 STOPPING=0 CHANNELS=2 DWELL_MS=300 CH=6 TUNE_FAIL=0"));
    clock_us += DEFENSE_HOP_DWELL_US;
    fail_tune = true;
    session_config.worker_poll(session_config.context);
    assert(tune_calls == 1);
    assert(defense_command(2, status_argv) == 0);
    assert(strstr(output, "TUNE_FAIL=1"));
    fail_stop = true;
    assert(!defense_stop(5000));
    assert(defense_busy() && released == 0);
    fail_stop = false;
    assert(defense_stop(5000));
    assert(released == 1 && stopped == 2 && !defense_busy());
    assert(defense_command(2, status_argv) == 0);
    assert(strstr(output, "STATUS RUNNING=0 STOPPING=0"));
    char *only_argv[] = {"defense", "start", "--only", "1"};
    assert(defense_command(4, only_argv) == 1);
    assert(started == 1);
    scan_available = true;
    assert(defense_command(4, only_argv) == 0);
    assert(strstr(output, "ARMED TARGETS=1 ONLY=1 ACTIVE=0"));
    assert(defense_stop(5000));
    assert(released == 2);
    fail_initial_tune = true;
    assert(defense_command(4, only_argv) == 1);
    assert(defense_command(2, status_argv) == 0);
    assert(strstr(output, "TUNE_FAIL=1"));
    assert(released == 3 && !defense_busy());
    fail_initial_tune = false;
    clock_us = 10000000;
    assert(defense_command(4, only_argv) == 0);
    uint8_t key_frame[512];
    size_t key_len = make_key(key_frame, 0, 1);
    wifi_security_decoded_t key_decoded;
    assert(wifi_security_decode(key_frame, key_len, &key_decoded));
    wifi_security_frame_slot_t slot = {0};
    memcpy(slot.bytes, key_frame, key_len);
    slot.captured_len = key_len;
    slot.timestamp_us = clock_us;
    slot.channel = 6;
    assert(session_config.consume(session_config.context, &slot, &key_decoded));
    unsigned before_hold = tune_calls;
    clock_us += DEFENSE_HOP_DWELL_US;
    session_config.worker_poll(session_config.context);
    assert(tune_calls == before_hold); /* PMKID window holds source channel. */
    clock_us = 12000000;
    session_config.worker_poll(session_config.context);
    assert(strstr(output, "TYPE=pmkid_half_handshake"));
    assert(defense_stop(5000));
    assert(tx_calls == 0); /* Passive PMKID observation never transmits. */
    char *bad_active[] = {"defense", "start", "--active"};
    assert(defense_command(3, bad_active) == 1);
    char *active_argv[] = {"defense", "start", "--only", "1", "--active"};
    clock_us = 20000000;
    assert(defense_command(5, active_argv) == 0);
    wifi_security_decoded_t deauth = {0};
    deauth.kind = WIFI_SEC_FRAME_MGMT;
    deauth.subtype = 0x0c;
    memcpy(deauth.bssid, test_ap, 6);
    uint64_t times[] = {20000000, 21200000, 22400000};
    for (size_t t = 0; t < 3; ++t) {
        slot.timestamp_us = times[t];
        assert(session_config.consume(session_config.context, &slot, &deauth));
    }
    key_len = make_key(key_frame, 0, 1);
    assert(wifi_security_decode(key_frame, key_len, &key_decoded));
    memcpy(slot.bytes, key_frame, key_len);
    slot.captured_len = key_len;
    slot.timestamp_us = clock_us = 22500000;
    assert(session_config.consume(session_config.context, &slot, &key_decoded));
    session_config.worker_poll(session_config.context);
    assert(tx_calls == 1 && core.status.decoy_tx_attempts == 1);
    assert(core.status.decoy_tx_failed == 1 &&
           core.status.decoy_tx_accepted == 0);
    assert(strstr(output, "ACTION TYPE=decoy_pmkid_m1"));
    assert(strstr(output, "OUTCOME=tx_failed"));
    assert(defense_stop(5000));
    puts("PASS: defense session start stop retry");
    return 0;
}
