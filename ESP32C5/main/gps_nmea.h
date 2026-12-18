#ifndef GPS_NMEA_H
#define GPS_NMEA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GPS_NMEA_LINE_CAPACITY 256

typedef enum {
    GPS_NMEA_SENTENCE_NONE = 0,
    GPS_NMEA_SENTENCE_RMC,
    GPS_NMEA_SENTENCE_GGA,
} gps_nmea_sentence_type_t;

typedef struct {
    gps_nmea_sentence_type_t type;
    bool fix_valid;
    double latitude;
    double longitude;
    float altitude;
    float accuracy;
    int satellites;
    bool utc_valid;
    int utc_year;
    int utc_month;
    int utc_day;
    int utc_hour;
    int utc_minute;
    int utc_second;
} gps_nmea_result_t;

typedef struct {
    char line[GPS_NMEA_LINE_CAPACITY];
    size_t length;
    bool dropping;
} gps_nmea_stream_t;

typedef bool (*gps_nmea_line_callback_t)(const char *line, void *ctx);

bool gps_nmea_parse_sentence(const char *sentence, gps_nmea_result_t *result);
void gps_nmea_stream_reset(gps_nmea_stream_t *stream);
bool gps_nmea_stream_feed(gps_nmea_stream_t *stream,
                          const uint8_t *data,
                          size_t length,
                          gps_nmea_line_callback_t callback,
                          void *ctx);

#endif
