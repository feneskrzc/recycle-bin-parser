#include "rbp/filetime.h"
#include "rbp/types.h"

#include <stdio.h>

/*
 * Civil-from-days algorithm (Howard Hinnant, public domain):
 * Converts days since 1970-01-01 (can be negative, e.g. -134774 for 1601-01-01)
 * to Gregorian (year, month, day) without overflow or platform time_t limits.
 */
static void civil_from_unix_days(int64_t z, int *out_year, int *out_month, int *out_day) {
    int64_t shifted = z + 719468;
    int64_t era = (shifted >= 0 ? shifted : shifted - 146096) / 146097;
    uint64_t doe = (uint64_t)(shifted - era * 146097); /* [0, 146096] */
    uint64_t yoe = (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U; /* [0, 399] */
    int64_t y = (int64_t)yoe + era * 400;
    uint64_t doy = doe - (365U * yoe + yoe / 4U - yoe / 100U); /* [0, 365] */
    uint64_t mp = (5U * doy + 2U) / 153U;                      /* [0, 11] */
    uint64_t d = doy - (153U * mp + 2U) / 5U + 1U;             /* [1, 31] */
    uint64_t m = mp < 10U ? mp + 3U : mp - 9U;                 /* [1, 12] */
    y += (m <= 2U) ? 1 : 0;

    *out_year = (int)y;
    *out_month = (int)m;
    *out_day = (int)d;
}

bool rbp_filetime_to_datetime(uint64_t filetime, rbp_datetime_t *out_dt) {
    if (out_dt == NULL) {
        return false;
    }

    /* 0 is conventionally unset/invalid; > 9999-12-31T23:59:59.9999999Z exceeds ISO 8601 4-digit year */
    if (filetime == 0ULL || filetime > RBP_FILETIME_MAX_VALID) {
        return false;
    }

    const uint64_t ticks_per_second = 10000000ULL;
    const uint64_t seconds_per_day = 86400ULL;
    const int64_t days_1601_to_1970 = 134774;

    uint64_t total_seconds = filetime / ticks_per_second;
    uint32_t ticks_rem = (uint32_t)(filetime % ticks_per_second);

    uint64_t days_since_1601 = total_seconds / seconds_per_day;
    uint64_t sec_of_day = total_seconds % seconds_per_day;

    int64_t unix_days = (int64_t)days_since_1601 - days_1601_to_1970;

    int year = 0;
    int month = 0;
    int day = 0;
    civil_from_unix_days(unix_days, &year, &month, &day);

    if (year < 1601 || year > 9999) {
        return false;
    }

    out_dt->year = year;
    out_dt->month = month;
    out_dt->day = day;
    out_dt->hour = (int)(sec_of_day / 3600ULL);
    out_dt->minute = (int)((sec_of_day % 3600ULL) / 60ULL);
    out_dt->second = (int)(sec_of_day % 60ULL);
    out_dt->ticks_100ns = ticks_rem;

    return true;
}

bool rbp_filetime_to_iso8601(uint64_t filetime, char *out_buf, size_t out_buf_size) {
    if (out_buf == NULL || out_buf_size < RBP_ISO8601_BUF_SIZE) {
        return false;
    }
    out_buf[0] = '\0';

    rbp_datetime_t dt;
    if (!rbp_filetime_to_datetime(filetime, &dt)) {
        return false;
    }

    int written = snprintf(out_buf, out_buf_size,
                           "%04d-%02d-%02dT%02d:%02d:%02d.%07uZ",
                           dt.year, dt.month, dt.day,
                           dt.hour, dt.minute, dt.second,
                           (unsigned int)dt.ticks_100ns);
    if (written < 0 || (size_t)written >= out_buf_size) {
        out_buf[0] = '\0';
        return false;
    }

    return true;
}
