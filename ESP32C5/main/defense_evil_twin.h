#ifndef DEFENSE_EVIL_TWIN_H
#define DEFENSE_EVIL_TWIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DEFENSE_SSID_CODEPOINTS 32U

typedef struct {
    uint32_t codepoints[DEFENSE_SSID_CODEPOINTS];
    uint8_t count;
} defense_ssid_t;

/* SSID remains byte-oriented at the radio boundary. Invalid UTF-8, control
 * bytes and names that normalize to empty are not compared. No case folding. */
bool defense_ssid_normalize(const uint8_t *bytes, size_t length,
                            defense_ssid_t *out);
/* Exact normalized match or one Unicode codepoint insertion, deletion or
 * substitution. A match is only a suspicion, never AP attribution. */
bool defense_ssid_similar(const defense_ssid_t *trusted,
                          const defense_ssid_t *candidate);

#endif
