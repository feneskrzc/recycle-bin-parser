#ifndef RBP_FILETIME_H
#define RBP_FILETIME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum FILETIME corresponding to 9999-12-31T23:59:59.9999999Z */
#define RBP_FILETIME_MAX_VALID  2650467743999999999ULL
/* 1970-01-01T00:00:00.0000000Z in FILETIME ticks */
#define RBP_FILETIME_UNIX_EPOCH 116444736000000000ULL
/* 2006-01-01T00:00:00.0000000Z (Vista era lower plausibility marker) */
#define RBP_FILETIME_VISTA_ERA  127805472000000000ULL
/* 2100-01-01T00:00:00.0000000Z (upper plausibility marker) */
#define RBP_FILETIME_YEAR_2100  157469184000000000ULL

typedef struct rbp_datetime {
    int year;
    int month;      /* 1..12 */
    int day;        /* 1..31 */
    int hour;       /* 0..23 */
    int minute;     /* 0..59 */
    int second;     /* 0..59 */
    uint32_t ticks_100ns; /* 0..9999999 */
} rbp_datetime_t;

/*
 * Converts a 64-bit Windows FILETIME to UTC date/time components.
 * Returns false if filetime is 0 (unset/invalid) or exceeds 9999-12-31T23:59:59.9999999Z.
 */
bool rbp_filetime_to_datetime(uint64_t filetime, rbp_datetime_t *out_dt);

/*
 * Formats a 64-bit Windows FILETIME as ISO 8601 UTC:
 *   YYYY-MM-DDTHH:MM:SS.fffffffZ
 * Returns false if filetime is invalid or out_buf_size < RBP_ISO8601_BUF_SIZE.
 */
bool rbp_filetime_to_iso8601(uint64_t filetime, char *out_buf, size_t out_buf_size);

#ifdef __cplusplus
}
#endif

#endif /* RBP_FILETIME_H */
