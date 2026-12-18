#include "gps_nmea.h"

#include <stdlib.h>
#include <string.h>

static bool nmea_get_field(const char *sentence, int index, char *out, size_t out_size)
{
    if (!sentence || !out || out_size == 0 || index < 0) return false;
    int field = 0;
    const char *start = sentence;
    for (const char *cursor = sentence;; cursor++) {
        char c = *cursor;
        if (c == ',' || c == '*' || c == '\0') {
            if (field == index) {
                size_t count = (size_t)(cursor - start);
                if (count >= out_size) count = out_size - 1;
                memcpy(out, start, count);
                out[count] = '\0';
                return true;
            }
            if (c == '*' || c == '\0') break;
            field++;
            start = cursor + 1;
        }
    }
    return false;
}

static bool nmea_is_type(const char *sentence, const char type[4])
{
    return sentence && sentence[0] == '$' && strlen(sentence) >= 6 &&
           sentence[3] == type[0] && sentence[4] == type[1] && sentence[5] == type[2];
}

static bool parse_two_digits(const char *value, int offset, int *out)
{
    if (!value || !out || value[offset] < '0' || value[offset] > '9' ||
        value[offset + 1] < '0' || value[offset + 1] > '9') return false;
    *out = (value[offset] - '0') * 10 + value[offset + 1] - '0';
    return true;
}

static bool parse_coordinate(const char *value, const char *hemisphere,
                             bool longitude, double *out)
{
    if (!value || !hemisphere || !out || !value[0] || !hemisphere[0]) return false;
    char *end = NULL;
    double raw = strtod(value, &end);
    if (end == value || *end != '\0' || raw <= 0.0) return false;
    int degrees = (int)(raw / 100.0);
    double minutes = raw - (double)degrees * 100.0;
    if (minutes < 0.0 || minutes >= 60.0) return false;
    if ((!longitude && degrees > 90) || (longitude && degrees > 180)) return false;
    double decimal = (double)degrees + minutes / 60.0;
    if (hemisphere[0] == 'S' || hemisphere[0] == 'W') decimal = -decimal;
    else if (hemisphere[0] != 'N' && hemisphere[0] != 'E') return false;
    *out = decimal;
    return true;
}

bool gps_nmea_parse_sentence(const char *sentence, gps_nmea_result_t *result)
{
    if (!sentence || !result) return false;
    memset(result, 0, sizeof(*result));

    if (nmea_is_type(sentence, "RMC")) {
        char utc[16] = "", status[4] = "", date[12] = "";
        result->type = GPS_NMEA_SENTENCE_RMC;
        nmea_get_field(sentence, 1, utc, sizeof(utc));
        nmea_get_field(sentence, 2, status, sizeof(status));
        nmea_get_field(sentence, 9, date, sizeof(date));
        if (status[0] == 'A' && strlen(utc) >= 6 && strlen(date) == 6 &&
            parse_two_digits(utc, 0, &result->utc_hour) &&
            parse_two_digits(utc, 2, &result->utc_minute) &&
            parse_two_digits(utc, 4, &result->utc_second) &&
            parse_two_digits(date, 0, &result->utc_day) &&
            parse_two_digits(date, 2, &result->utc_month) &&
            parse_two_digits(date, 4, &result->utc_year)) {
            result->utc_year += 2000;
            result->utc_valid = true;
        }
        return true;
    }

    if (nmea_is_type(sentence, "GGA")) {
        char lat[24] = "", lat_hemi[4] = "", lon[24] = "", lon_hemi[4] = "";
        char quality[8] = "", satellites[8] = "", hdop[16] = "", altitude[16] = "";
        result->type = GPS_NMEA_SENTENCE_GGA;
        nmea_get_field(sentence, 2, lat, sizeof(lat));
        nmea_get_field(sentence, 3, lat_hemi, sizeof(lat_hemi));
        nmea_get_field(sentence, 4, lon, sizeof(lon));
        nmea_get_field(sentence, 5, lon_hemi, sizeof(lon_hemi));
        nmea_get_field(sentence, 6, quality, sizeof(quality));
        nmea_get_field(sentence, 7, satellites, sizeof(satellites));
        nmea_get_field(sentence, 8, hdop, sizeof(hdop));
        nmea_get_field(sentence, 9, altitude, sizeof(altitude));
        result->satellites = atoi(satellites);
        result->altitude = (float)atof(altitude);
        result->accuracy = (float)(atof(hdop) * 4.0);
        result->fix_valid = atoi(quality) > 0 &&
            parse_coordinate(lat, lat_hemi, false, &result->latitude) &&
            parse_coordinate(lon, lon_hemi, true, &result->longitude);
        return true;
    }

    return false;
}

void gps_nmea_stream_reset(gps_nmea_stream_t *stream)
{
    if (!stream) return;
    memset(stream, 0, sizeof(*stream));
}

bool gps_nmea_stream_feed(gps_nmea_stream_t *stream,
                          const uint8_t *data,
                          size_t length,
                          gps_nmea_line_callback_t callback,
                          void *ctx)
{
    if (!stream || (!data && length) || !callback) return false;
    bool accepted = false;
    for (size_t i = 0; i < length; i++) {
        char c = (char)data[i];
        if (c == '$') {
            stream->length = 0;
            stream->dropping = false;
        }
        if (c == '\r' || c == '\n') {
            if (!stream->dropping && stream->length > 0) {
                stream->line[stream->length] = '\0';
                if (callback(stream->line, ctx)) accepted = true;
            }
            stream->length = 0;
            stream->dropping = false;
            continue;
        }
        if (stream->dropping) continue;
        if (stream->length + 1 >= sizeof(stream->line)) {
            stream->length = 0;
            stream->dropping = true;
            continue;
        }
        stream->line[stream->length++] = c;
    }
    return accepted;
}
