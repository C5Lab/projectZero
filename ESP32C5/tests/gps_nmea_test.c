#include "gps_nmea.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static bool accept_fix(const char *line, void *ctx)
{
    gps_nmea_result_t result;
    int *lines = (int *)ctx;
    (*lines)++;
    return gps_nmea_parse_sentence(line, &result) &&
           result.type == GPS_NMEA_SENTENCE_GGA && result.fix_valid;
}

static void test_valid_gga_talkers(void)
{
    const char *talkers[] = {"$GPGGA", "$GNGGA", "$GAGGA", "$GLGGA", "$BDGGA"};
    for (size_t i = 0; i < sizeof(talkers) / sizeof(talkers[0]); i++) {
        char sentence[160];
        snprintf(sentence, sizeof(sentence),
                 "%s,123519.00,4807.038,N,01131.000,E,1,08,0.90,545.4,M,46.9,M,,*47",
                 talkers[i]);
        gps_nmea_result_t result;
        CHECK(gps_nmea_parse_sentence(sentence, &result));
        CHECK(result.type == GPS_NMEA_SENTENCE_GGA);
        CHECK(result.fix_valid);
        CHECK(fabs(result.latitude - 48.1173) < 0.00001);
        CHECK(fabs(result.longitude - 11.5166667) < 0.00001);
        CHECK(result.satellites == 8);
    }
}

static void test_empty_fields_do_not_shift_quality(void)
{
    gps_nmea_result_t result;
    CHECK(gps_nmea_parse_sentence("$GNGGA,123519.00,,,,,0,00,99.99,,,,,,*00", &result));
    CHECK(result.type == GPS_NMEA_SENTENCE_GGA);
    CHECK(!result.fix_valid);
    CHECK(result.satellites == 0);
}

static void test_split_stream_preserves_complete_sentence(void)
{
    static const char first[] = "noise\r\n$GNGGA,123519.00,4807.";
    static const char second[] = "038,N,01131.000,E,1,08,0.90,545.4,M,46.9,M,,*47\r\n";
    gps_nmea_stream_t stream;
    gps_nmea_stream_reset(&stream);
    int lines = 0;
    CHECK(!gps_nmea_stream_feed(&stream, (const uint8_t *)first, strlen(first), accept_fix, &lines));
    CHECK(gps_nmea_stream_feed(&stream, (const uint8_t *)second, strlen(second), accept_fix, &lines));
    CHECK(lines == 2);
}

static void test_rmc_utc(void)
{
    gps_nmea_result_t result;
    CHECK(gps_nmea_parse_sentence(
        "$GNRMC,123519.00,A,4807.038,N,01131.000,E,0.0,0.0,181226,,,A*00", &result));
    CHECK(result.type == GPS_NMEA_SENTENCE_RMC);
    CHECK(result.utc_valid);
    CHECK(result.utc_year == 2026 && result.utc_month == 12 && result.utc_day == 18);
    CHECK(result.utc_hour == 12 && result.utc_minute == 35 && result.utc_second == 19);
}

int main(void)
{
    test_valid_gga_talkers();
    test_empty_fields_do_not_shift_quality();
    test_split_stream_preserves_complete_sentence();
    test_rmc_utc();
    puts("PASS: GPS NMEA parser and stream");
    return 0;
}
