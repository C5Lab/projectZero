#include "defense_evil_twin.h"

#include <string.h>

static bool invisible(uint32_t cp)
{
    return cp == 0x00adU || cp == 0x200bU || cp == 0x200cU ||
           cp == 0x200dU || cp == 0x2060U || cp == 0xfeffU;
}

bool defense_ssid_normalize(const uint8_t *bytes, size_t length,
                            defense_ssid_t *out)
{
    if (out == NULL) return false;
    memset(out, 0, sizeof(*out));
    if (bytes == NULL || length == 0U || length > 32U) return false;
    for (size_t i = 0; i < length;) {
        uint32_t cp = bytes[i];
        size_t extra = 0U;
        uint32_t minimum = 0U;
        if (cp >= 0xc2U && cp <= 0xdfU) {
            cp &= 0x1fU; extra = 1U; minimum = 0x80U;
        } else if (cp >= 0xe0U && cp <= 0xefU) {
            cp &= 0x0fU; extra = 2U; minimum = 0x800U;
        } else if (cp >= 0xf0U && cp <= 0xf4U) {
            cp &= 0x07U; extra = 3U; minimum = 0x10000U;
        } else if (cp >= 0x80U) return false;
        if (i + extra >= length) return false;
        for (size_t j = 1U; j <= extra; ++j) {
            if ((bytes[i + j] & 0xc0U) != 0x80U) return false;
            cp = (cp << 6U) | (bytes[i + j] & 0x3fU);
        }
        i += extra + 1U;
        if ((extra != 0U && cp < minimum) || cp > 0x10ffffU ||
            (cp >= 0xd800U && cp <= 0xdfffU) || cp == 0U ||
            cp < 0x20U || (cp >= 0x7fU && cp <= 0x9fU)) return false;
        if (invisible(cp)) continue;
        out->codepoints[out->count++] = cp;
    }
    while (out->count != 0U &&
           (out->codepoints[out->count - 1U] == 0x20U ||
            out->codepoints[out->count - 1U] == 0xa0U)) --out->count;
    return out->count != 0U;
}

bool defense_ssid_similar(const defense_ssid_t *a, const defense_ssid_t *b)
{
    if (a == NULL || b == NULL || a->count == 0U || b->count == 0U ||
        a->count > DEFENSE_SSID_CODEPOINTS ||
        b->count > DEFENSE_SSID_CODEPOINTS) return false;
    int difference = (int)a->count - (int)b->count;
    if (difference < -1 || difference > 1) return false;
    size_t i = 0U, j = 0U;
    unsigned edits = 0U;
    while (i < a->count && j < b->count) {
        if (a->codepoints[i] == b->codepoints[j]) { ++i; ++j; continue; }
        if (++edits > 1U) return false;
        if (difference >= 0) ++i;
        if (difference <= 0) ++j;
    }
    return edits + (unsigned)(i < a->count || j < b->count) <= 1U;
}
