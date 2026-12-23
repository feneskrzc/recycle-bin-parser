#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "rbp/filetime.h"
#include "rbp/output.h"
#include "rbp/parser.h"
#include "rbp/scanner.h"
#include "rbp/types.h"
#include "rbp/utf16.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <direct.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond) do { \
    g_tests_run++; \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_U64(actual, expected) do { \
    g_tests_run++; \
    uint64_t _a = (uint64_t)(actual); \
    uint64_t _e = (uint64_t)(expected); \
    if (_a != _e) { \
        fprintf(stderr, "[FAIL] %s:%d: expected %" PRIu64 ", got %" PRIu64 "\n", __FILE__, __LINE__, _e, _a); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_STR(actual, expected) do { \
    g_tests_run++; \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (_a == NULL || _e == NULL || strcmp(_a, _e) != 0) { \
        fprintf(stderr, "[FAIL] %s:%d: expected '%s', got '%s'\n", \
                __FILE__, __LINE__, _e ? _e : "(null)", _a ? _a : "(null)"); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

static bool record_has_warning_substr(const rbp_record_t *rec, const char *needle) {
    for (size_t i = 0U; i < rec->warnings.count; ++i) {
        if (strstr(rec->warnings.items[i], needle) != NULL) {
            return true;
        }
    }
    return false;
}

/* Helpers to write little-endian integers into synthetic binary fixtures */
static void put_u16_le(uint8_t *buf, size_t off, uint16_t v) {
    buf[off]     = (uint8_t)(v & 0xFFU);
    buf[off + 1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void put_u32_le(uint8_t *buf, size_t off, uint32_t v) {
    buf[off]     = (uint8_t)(v & 0xFFU);
    buf[off + 1] = (uint8_t)((v >> 8U) & 0xFFU);
    buf[off + 2] = (uint8_t)((v >> 16U) & 0xFFU);
    buf[off + 3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void put_u64_le(uint8_t *buf, size_t off, uint64_t v) {
    for (size_t i = 0U; i < 8U; ++i) {
        buf[off + i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

/* Encodes a UTF-8 string into UTF-16LE code units (with optional trailing NUL) for fixture building */
static size_t encode_utf8_to_utf16le(const char *utf8, uint8_t *out, size_t out_cap, bool add_nul) {
    size_t pos = 0U;
    const unsigned char *p = (const unsigned char *)utf8;
    while (*p != '\0') {
        uint32_t cp = 0U;
        if (*p < 0x80U) {
            cp = *p++;
        } else if ((*p & 0xE0U) == 0xC0U) {
            cp = ((uint32_t)(p[0] & 0x1FU) << 6U) | (uint32_t)(p[1] & 0x3FU);
            p += 2;
        } else if ((*p & 0xF0U) == 0xE0U) {
            cp = ((uint32_t)(p[0] & 0x0FU) << 12U) |
                 ((uint32_t)(p[1] & 0x3FU) << 6U) |
                 (uint32_t)(p[2] & 0x3FU);
            p += 3;
        } else if ((*p & 0xF8U) == 0xF0U) {
            cp = ((uint32_t)(p[0] & 0x07U) << 18U) |
                 ((uint32_t)(p[1] & 0x3FU) << 12U) |
                 ((uint32_t)(p[2] & 0x3FU) << 6U) |
                 (uint32_t)(p[3] & 0x3FU);
            p += 4;
        } else {
            break;
        }

        if (cp <= 0xFFFFU) {
            if (pos + 2U > out_cap) { break; }
            put_u16_le(out, pos, (uint16_t)cp);
            pos += 2U;
        } else {
            uint32_t adj = cp - 0x10000U;
            uint16_t hi = (uint16_t)(0xD800U + (adj >> 10U));
            uint16_t lo = (uint16_t)(0xDC00U + (adj & 0x3FFU));
            if (pos + 4U > out_cap) { break; }
            put_u16_le(out, pos, hi);
            put_u16_le(out, pos + 2U, lo);
            pos += 4U;
        }
    }
    if (add_nul && pos + 2U <= out_cap) {
        put_u16_le(out, pos, 0x0000U);
        pos += 2U;
    }
    return pos;
}

static bool write_bytes_to_file(const char *path, const uint8_t *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return false;
    }
    bool ok = (len == 0U) || (fwrite(data, 1U, len, fp) == len);
    if (fclose(fp) != 0) {
        ok = false;
    }
    return ok;
}

static char *read_text_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    char *buf = (char *)malloc((size_t)sz + 1U);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    size_t got = fread(buf, 1U, (size_t)sz, fp);
    buf[got] = '\0';
    fclose(fp);
    return buf;
}

static void make_dir_ignore_exists(const char *path) {
#if defined(_WIN32)
    (void)_mkdir(path);
#else
    (void)mkdir(path, 0755);
#endif
}

/* --- Test 1: Independent FILETIME vectors --- */
static void test_filetime_conversions(void) {
    char iso[RBP_ISO8601_BUF_SIZE];

    /* Unix epoch: 1970-01-01T00:00:00.0000000Z */
    ASSERT_TRUE(rbp_filetime_to_iso8601(116444736000000000ULL, iso, sizeof(iso)));
    ASSERT_EQ_STR(iso, "1970-01-01T00:00:00.0000000Z");

    /* Known modern timestamp: 2025-03-14T15:09:26.1234567Z */
    ASSERT_TRUE(rbp_filetime_to_iso8601(133864385661234567ULL, iso, sizeof(iso)));
    ASSERT_EQ_STR(iso, "2025-03-14T15:09:26.1234567Z");

    /* Leap year date: 2024-02-29T23:59:59.9999999Z */
    ASSERT_TRUE(rbp_filetime_to_iso8601(133537247999999999ULL, iso, sizeof(iso)));
    ASSERT_EQ_STR(iso, "2024-02-29T23:59:59.9999999Z");

    /* Minimum non-zero FILETIME: 1601-01-01T00:00:00.0000001Z */
    ASSERT_TRUE(rbp_filetime_to_iso8601(1ULL, iso, sizeof(iso)));
    ASSERT_EQ_STR(iso, "1601-01-01T00:00:00.0000001Z");

    /* Maximum valid 4-digit ISO 8601 year: 9999-12-31T23:59:59.9999999Z */
    ASSERT_TRUE(rbp_filetime_to_iso8601(RBP_FILETIME_MAX_VALID, iso, sizeof(iso)));
    ASSERT_EQ_STR(iso, "9999-12-31T23:59:59.9999999Z");

    /* Invalid timestamps: 0, MAX+1, UINT64_MAX */
    ASSERT_TRUE(!rbp_filetime_to_iso8601(0ULL, iso, sizeof(iso)));
    ASSERT_TRUE(!rbp_filetime_to_iso8601(RBP_FILETIME_MAX_VALID + 1ULL, iso, sizeof(iso)));
    ASSERT_TRUE(!rbp_filetime_to_iso8601(UINT64_MAX, iso, sizeof(iso)));
}

/* --- Test 2: UTF-16LE -> UTF-8 including Turkish, Unicode, surrogate pairs, invalid surrogates --- */
static void test_utf16_decoding(void) {
    /* Turkish characters: C:\Çalışma\İstanbul\ğüŞÖçĞ.txt */
    const uint8_t turkish_utf16le[] = {
        'C',0x00, ':',0x00, '\\',0x00,
        0xC7,0x00, /* Ç U+00C7 */
        'a',0x00, 'l',0x00,
        0x31,0x01, /* ı U+0131 */
        0x5F,0x01, /* ş U+015F */
        'm',0x00, 'a',0x00, '\\',0x00,
        0x30,0x01, /* İ U+0130 */
        's',0x00, 't',0x00, 'a',0x00, 'n',0x00, 'b',0x00, 'u',0x00, 'l',0x00, '\\',0x00,
        0x1F,0x01, /* ğ U+011F */
        0xFC,0x00, /* ü U+00FC */
        0x5E,0x01, /* Ş U+015E */
        0xD6,0x00, /* Ö U+00D6 */
        0xE7,0x00, /* ç U+00E7 */
        0x1E,0x01, /* Ğ U+011E */
        '.',0x00, 't',0x00, 'x',0x00, 't',0x00,
        0x00,0x00
    };
    char *decoded = NULL;
    rbp_utf16_decode_info_t info;
    ASSERT_TRUE(rbp_utf16le_to_utf8(turkish_utf16le, sizeof(turkish_utf16le), &decoded, &info));
    ASSERT_EQ_STR(decoded, "C:\\\xC3\x87" "al\xC4\xB1\xC5\x9F" "ma\\\xC4\xB0" "stanbul\\\xC4\x9F\xC3\xBC\xC5\x9E\xC3\x96\xC3\xA7\xC4\x9E.txt");
    ASSERT_TRUE(info.found_nul);
    ASSERT_TRUE(!info.had_invalid_surrogate);
    free(decoded);

    /* Valid surrogate pair: U+1F4C4 (PAGE FACING UP = 0xD83D 0xDCC4) + Euro (U+20AC) */
    const uint8_t surrogate_utf16le[] = {
        0x3D,0xD8, 0xC4,0xDC, /* U+1F4C4 -> F0 9F 93 84 */
        0xAC,0x20,            /* U+20AC  -> E2 82 AC */
        0x00,0x00
    };
    ASSERT_TRUE(rbp_utf16le_to_utf8(surrogate_utf16le, sizeof(surrogate_utf16le), &decoded, &info));
    ASSERT_EQ_STR(decoded, "\xF0\x9F\x93\x84\xE2\x82\xAC");
    ASSERT_TRUE(info.found_nul);
    ASSERT_TRUE(!info.had_invalid_surrogate);
    free(decoded);

    /* Unpaired high surrogate followed by 'A' and unpaired low surrogate */
    const uint8_t broken_surrogate[] = {
        0x00,0xD8, /* unpaired high */
        'A',0x00,
        0x00,0xDC, /* unpaired low */
        0x00,0x00
    };
    ASSERT_TRUE(rbp_utf16le_to_utf8(broken_surrogate, sizeof(broken_surrogate), &decoded, &info));
    ASSERT_EQ_STR(decoded, "\xEF\xBF\xBD" "A" "\xEF\xBF\xBD");
    ASSERT_TRUE(info.had_invalid_surrogate);
    free(decoded);

    /* Odd byte length */
    const uint8_t odd_bytes[] = { 'O', 0x00, 'K', 0x00, 0xFF };
    ASSERT_TRUE(rbp_utf16le_to_utf8(odd_bytes, sizeof(odd_bytes), &decoded, &info));
    ASSERT_EQ_STR(decoded, "OK");
    ASSERT_TRUE(info.had_trailing_odd_byte);
    ASSERT_TRUE(!info.found_nul);
    free(decoded);
}

/* --- Test 3: Synthetic Version 1 binary fixtures --- */
static void test_version1_fixtures(void) {
    uint8_t v1[RBP_V1_CANONICAL_SIZE];
    memset(v1, 0, sizeof(v1));

    put_u64_le(v1, 0U, 1ULL);                   /* Version 1 */
    put_u64_le(v1, 8U, 1048576ULL);             /* 1 MiB original file size */
    put_u64_le(v1, 16U, 133864385661234567ULL); /* 2025-03-14T15:09:26.1234567Z */
    const char *expected_path = "C:\\Users\\Analyst\\Documents\\evidence_v1.docx";
    (void)encode_utf8_to_utf16le(expected_path, v1 + 24U, RBP_V1_PATH_BYTES, true);

    rbp_record_t rec;
    rbp_status_t st = rbp_parse_buffer(v1, sizeof(v1),
        "C:\\$Recycle.Bin\\S-1-5-21-111111111-222222222-333333333-1001\\$IV1TEST.docx", &rec);
    ASSERT_EQ_U64(st, RBP_OK);
    ASSERT_EQ_U64(rec.format_version, 1ULL);
    ASSERT_EQ_U64(rec.original_file_size, 1048576ULL);
    ASSERT_EQ_U64(rec.raw_filetime, 133864385661234567ULL);
    ASSERT_TRUE(rec.deleted_time_valid);
    ASSERT_EQ_STR(rec.deleted_time_utc, "2025-03-14T15:09:26.1234567Z");
    ASSERT_EQ_STR(rec.original_path, expected_path);
    ASSERT_EQ_STR(rec.original_filename, "evidence_v1.docx");
    ASSERT_EQ_STR(rec.inferred_sid, "S-1-5-21-111111111-222222222-333333333-1001");
    ASSERT_EQ_U64(rec.warnings.count, 0ULL);
    rbp_record_free(&rec);

    /* V1 with non-zero slack bytes after NUL */
    v1[500] = 0xAAU;
    v1[501] = 0x55U;
    st = rbp_parse_buffer(v1, sizeof(v1), "$ISLACK.bin", &rec);
    ASSERT_EQ_U64(st, RBP_OK);
    ASSERT_EQ_STR(rec.original_path, expected_path);
    ASSERT_TRUE(record_has_warning_substr(&rec, "Non-zero slack"));
    rbp_record_free(&rec);

    /* V1 truncated (< 544 bytes) with odd byte length (81 bytes) */
    st = rbp_parse_buffer(v1, 81U, "$ITRUNC.bin", &rec);
    ASSERT_EQ_U64(st, RBP_OK);
    ASSERT_TRUE(record_has_warning_substr(&rec, "truncated"));
    ASSERT_TRUE(record_has_warning_substr(&rec, "odd byte length"));
    rbp_record_free(&rec);

    /* V1 oversized (> 544 bytes) */
    uint8_t v1_extra[560];
    memset(v1_extra, 0, sizeof(v1_extra));
    memcpy(v1_extra, v1, sizeof(v1));
    v1_extra[500] = 0U;
    v1_extra[501] = 0U;
    st = rbp_parse_buffer(v1_extra, sizeof(v1_extra), "$IEXTRA.bin", &rec);
    ASSERT_EQ_U64(st, RBP_OK);
    ASSERT_TRUE(record_has_warning_substr(&rec, "trailing bytes"));
    rbp_record_free(&rec);
}

/* --- Test 4: Synthetic Version 2 binary fixtures (long paths, Unicode, anomalies) --- */
static void test_version2_fixtures(void) {
    /* Long path (> 320 chars, well beyond MAX_PATH=260) with Turkish & emoji surrogate pair */
    char long_path[512];
    strcpy(long_path, "C:\\Users\\AdliBili\xC5\x9Fim\\");
    for (int i = 0; i < 12; ++i) {
        strcat(long_path, "uzun_klasor_yolu_segmenti\\");
    }
    strcat(long_path, "\xC3\xA7\xC4\x9F\xC4\xB1\xC3\xB6\xC5\x9F\xC3\xBC_\xF0\x9F\x93\x84_rapor.pdf");

    uint8_t utf16_buf[2048];
    size_t utf16_bytes = encode_utf8_to_utf16le(long_path, utf16_buf, sizeof(utf16_buf), true);
    uint32_t char_count = (uint32_t)(utf16_bytes / 2U);
    ASSERT_TRUE(char_count > 300U);

    size_t total_len = RBP_V2_HEADER_SIZE + utf16_bytes;
    uint8_t *v2 = (uint8_t *)malloc(total_len);
    ASSERT_TRUE(v2 != NULL);

    put_u64_le(v2, 0U, 2ULL);                   /* Version 2 */
    put_u64_le(v2, 8U, 9876543210ULL);          /* > 4 GiB size to verify 64-bit handling */
    put_u64_le(v2, 16U, 133537247999999999ULL); /* 2024-02-29T23:59:59.9999999Z */
    put_u32_le(v2, 24U, char_count);
    memcpy(v2 + RBP_V2_HEADER_SIZE, utf16_buf, utf16_bytes);

    rbp_record_t rec;
    rbp_status_t st = rbp_parse_buffer(v2, total_len,
        "/mnt/evidence/$Recycle.Bin/S-1-5-21-999-888-777-1002/$ILONG01.pdf", &rec);
    ASSERT_EQ_U64(st, RBP_OK);
    ASSERT_EQ_U64(rec.format_version, 2ULL);
    ASSERT_EQ_U64(rec.original_file_size, 9876543210ULL);
    ASSERT_EQ_STR(rec.deleted_time_utc, "2024-02-29T23:59:59.9999999Z");
    ASSERT_EQ_STR(rec.original_path, long_path);
    ASSERT_EQ_STR(rec.original_filename, "\xC3\xA7\xC4\x9F\xC4\xB1\xC3\xB6\xC5\x9F\xC3\xBC_\xF0\x9F\x93\x84_rapor.pdf");
    ASSERT_EQ_STR(rec.inferred_sid, "S-1-5-21-999-888-777-1002");
    ASSERT_EQ_U64(rec.warnings.count, 0ULL);
    rbp_record_free(&rec);
    free(v2);

    /* V2 missing NUL terminator + trailing payload bytes */
    uint8_t v2_nonul[128];
    memset(v2_nonul, 0xCC, sizeof(v2_nonul));
    size_t ulen = encode_utf8_to_utf16le("C:\\no_nul.txt", v2_nonul + 28U, 64U, false);
    put_u64_le(v2_nonul, 0U, 2ULL);
    put_u64_le(v2_nonul, 8U, 100ULL);
    put_u64_le(v2_nonul, 16U, 133864385661234567ULL);
    put_u32_le(v2_nonul, 24U, (uint32_t)(ulen / 2U));
    st = rbp_parse_buffer(v2_nonul, 28U + ulen + 8U, "$INONUL.txt", &rec);
    ASSERT_EQ_U64(st, RBP_OK);
    ASSERT_EQ_STR(rec.original_path, "C:\\no_nul.txt");
    ASSERT_TRUE(record_has_warning_substr(&rec, "not NUL-terminated"));
    ASSERT_TRUE(record_has_warning_substr(&rec, "trailing bytes"));
    rbp_record_free(&rec);

    /* V2 embedded NUL hiding trailing non-zero UTF-16 payload (anti-forensics detection) */
    uint8_t v2_hidden[128];
    memset(v2_hidden, 0, sizeof(v2_hidden));
    size_t p1 = encode_utf8_to_utf16le("C:\\visible.txt", v2_hidden + 28U, 40U, true);
    size_t p2 = encode_utf8_to_utf16le("C:\\HIDDEN.exe", v2_hidden + 28U + p1, 40U, true);
    put_u64_le(v2_hidden, 0U, 2ULL);
    put_u64_le(v2_hidden, 8U, 512ULL);
    put_u64_le(v2_hidden, 16U, 133864385661234567ULL);
    put_u32_le(v2_hidden, 24U, (uint32_t)((p1 + p2) / 2U));
    st = rbp_parse_buffer(v2_hidden, 28U + p1 + p2, "$IHIDDEN.txt", &rec);
    ASSERT_EQ_U64(st, RBP_OK);
    ASSERT_EQ_STR(rec.original_path, "C:\\visible.txt");
    ASSERT_TRUE(record_has_warning_substr(&rec, "Non-zero hidden bytes"));
    rbp_record_free(&rec);
}

/* --- Test 5: Corrupted headers, invalid path lengths, overflow traps, invalid/anomalous timestamps --- */
static void test_corrupted_and_malformed(void) {
    rbp_record_t rec;
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));

    /* Empty and short buffers */
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 0U, "empty.bin", &rec), RBP_ERR_TRUNCATED);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 12U, "short.bin", &rec), RBP_ERR_TRUNCATED);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 23U, "short23.bin", &rec), RBP_ERR_TRUNCATED);

    /* Oversized file cap (> RBP_MAX_FILE_BYTES = 1 MiB) */
    uint8_t *oversized = (uint8_t *)calloc(1U, RBP_MAX_FILE_BYTES + 1U);
    ASSERT_TRUE(oversized != NULL);
    ASSERT_EQ_U64(rbp_parse_buffer(oversized, RBP_MAX_FILE_BYTES + 1U, "huge.bin", &rec),
                  RBP_ERR_FILE_TOO_LARGE);
    free(oversized);

    /* Unsupported version 0, 3, and UINT64_MAX */
    put_u64_le(buf, 0U, 0ULL);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "ver0.bin", &rec), RBP_ERR_UNSUPPORTED_VERSION);
    put_u64_le(buf, 0U, 3ULL);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "ver3.bin", &rec), RBP_ERR_UNSUPPORTED_VERSION);
    put_u64_le(buf, 0U, UINT64_MAX);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "vermax.bin", &rec), RBP_ERR_UNSUPPORTED_VERSION);

    /* V2 truncated header (24..27 bytes) */
    put_u64_le(buf, 0U, 2ULL);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 24U, "v2_24.bin", &rec), RBP_ERR_TRUNCATED);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 27U, "v2_27.bin", &rec), RBP_ERR_TRUNCATED);

    /* V2 invalid path lengths: 0, 0xFFFFFFFF (overflow trap), > remaining */
    put_u32_le(buf, 24U, 0U);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "v2_len0.bin", &rec), RBP_ERR_INVALID_PATH_LENGTH);

    put_u32_le(buf, 24U, 0xFFFFFFFFU);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "v2_overflow.bin", &rec), RBP_ERR_INVALID_PATH_LENGTH);

    put_u32_le(buf, 24U, 0x80000001U);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "v2_overflow2.bin", &rec), RBP_ERR_INVALID_PATH_LENGTH);

    put_u32_le(buf, 24U, 100U); /* Needs 200 bytes, only 4 remaining */
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "v2_short_payload.bin", &rec), RBP_ERR_INVALID_PATH_LENGTH);

    /* Invalid timestamps (0 and UINT64_MAX) and plausible-era anomaly warnings (< 2006 and >= 2100) */
    memset(buf, 0, sizeof(buf));
    put_u64_le(buf, 0U, 2ULL);
    put_u64_le(buf, 8U, 42ULL);
    put_u64_le(buf, 16U, 0ULL);
    put_u32_le(buf, 24U, 2U);
    put_u16_le(buf, 28U, 'X');
    put_u16_le(buf, 30U, 0U);

    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "ts0.bin", &rec), RBP_OK);
    ASSERT_TRUE(!rec.deleted_time_valid);
    ASSERT_EQ_STR(rec.deleted_time_utc, "");
    ASSERT_TRUE(record_has_warning_substr(&rec, "zero"));
    rbp_record_free(&rec);

    put_u64_le(buf, 16U, UINT64_MAX);
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "tsmax.bin", &rec), RBP_OK);
    ASSERT_TRUE(!rec.deleted_time_valid);
    ASSERT_EQ_U64(rec.raw_filetime, UINT64_MAX);
    ASSERT_TRUE(record_has_warning_substr(&rec, "out of valid ISO 8601 range"));
    rbp_record_free(&rec);

    put_u64_le(buf, 16U, RBP_FILETIME_UNIX_EPOCH); /* 1970 < 2006 */
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "ts_pre2006.bin", &rec), RBP_OK);
    ASSERT_TRUE(rec.deleted_time_valid);
    ASSERT_TRUE(record_has_warning_substr(&rec, "predates Windows Vista"));
    rbp_record_free(&rec);

    put_u64_le(buf, 16U, RBP_FILETIME_YEAR_2100); /* 2100 >= 2100 */
    ASSERT_EQ_U64(rbp_parse_buffer(buf, 32U, "ts_2100.bin", &rec), RBP_OK);
    ASSERT_TRUE(rec.deleted_time_valid);
    ASSERT_TRUE(record_has_warning_substr(&rec, "year 2100"));
    rbp_record_free(&rec);
}

/* --- Test 6: SID validation strictness --- */
static void test_sid_extraction(void) {
    char *sid = rbp_extract_inferred_sid("C:\\$Recycle.Bin\\S-1-5-21-3623811015-3361044348-30300820-1013\\$I123.txt");
    ASSERT_EQ_STR(sid, "S-1-5-21-3623811015-3361044348-30300820-1013");
    free(sid);

    sid = rbp_extract_inferred_sid("/evidence/S-1-5-18/$ISYS.bin");
    ASSERT_EQ_STR(sid, "S-1-5-18");
    free(sid);

    /* Reject invalid authority (> 18) and 64-bit overflowing sub-authority (> UINT32_MAX) */
    ASSERT_TRUE(rbp_extract_inferred_sid("/cases/S-1-2026-01/$I1.bin") == NULL);
    ASSERT_TRUE(rbp_extract_inferred_sid("/cases/S-1-5-999999999999999/$I1.bin") == NULL);
}

/* --- Test 7: CSV escaping, formula injection protection, JSON UTF-8 safety, table ANSI sanitization --- */
static void test_output_escaping(void) {
    char *c = rbp_csv_escape_field("=cmd|'/C calc'!A0", true);
    ASSERT_EQ_STR(c, "\"'=cmd|'/C calc'!A0\"");
    free(c);

    c = rbp_csv_escape_field("+SUM(A1:A2)", true);
    ASSERT_EQ_STR(c, "\"'+SUM(A1:A2)\"");
    free(c);

    c = rbp_csv_escape_field("-2+3", true);
    ASSERT_EQ_STR(c, "\"'-2+3\"");
    free(c);

    c = rbp_csv_escape_field("@HYPERLINK(\"http://evil\")", true);
    ASSERT_EQ_STR(c, "\"'@HYPERLINK(\"\"http://evil\"\")\"");
    free(c);

    c = rbp_csv_escape_field("  =1+1", true);
    ASSERT_EQ_STR(c, "\"'  =1+1\"");
    free(c);

    c = rbp_csv_escape_field("\t=1+1", true);
    ASSERT_EQ_STR(c, "\"'\t=1+1\"");
    free(c);

    c = rbp_csv_escape_field("\xEF\xBB\xBF=1+1", true);
    ASSERT_EQ_STR(c, "\"'\xEF\xBB\xBF=1+1\"");
    free(c);

    c = rbp_csv_escape_field("normal, \"quoted\"\nline", true);
    ASSERT_EQ_STR(c, "\"normal, \"\"quoted\"\"\nline\"");
    free(c);

    c = rbp_csv_escape_field("plain.txt", true);
    ASSERT_EQ_STR(c, "plain.txt");
    free(c);

    /* JSON escaping including invalid non-UTF-8 raw bytes */
    char *j = rbp_json_escape_string("C:\\Users\\\"test\"\n\t\x07");
    ASSERT_EQ_STR(j, "C:\\\\Users\\\\\\\"test\\\"\\n\\t\\u0007");
    free(j);

    j = rbp_json_escape_string("bad_\xFF\xE9_utf8");
    ASSERT_EQ_STR(j, "bad_\\ufffd\\ufffd_utf8");
    free(j);

    /* Table ANSI escape neutralization */
    uint8_t v2_ansi[128];
    memset(v2_ansi, 0, sizeof(v2_ansi));
    size_t ulen = encode_utf8_to_utf16le("C:\\\x1B[31mevil\r\n.txt", v2_ansi + 28U, 64U, true);
    put_u64_le(v2_ansi, 0U, 2ULL);
    put_u64_le(v2_ansi, 8U, 10ULL);
    put_u64_le(v2_ansi, 16U, 133864385661234567ULL);
    put_u32_le(v2_ansi, 24U, (uint32_t)(ulen / 2U));

    rbp_record_t rec;
    ASSERT_EQ_U64(rbp_parse_buffer(v2_ansi, 28U + ulen, "$IANSI.txt", &rec), RBP_OK);
    rbp_scan_result_t res;
    rbp_scan_result_init(&res);
    ASSERT_EQ_U64(rbp_scan_result_add_record(&res, &rec), RBP_OK);

    make_dir_ignore_exists("rbp_test_sandbox");
    FILE *ftbl = fopen("rbp_test_sandbox/table.txt", "wb");
    ASSERT_TRUE(ftbl != NULL);
    ASSERT_EQ_U64(rbp_write_output(ftbl, &res, RBP_FORMAT_TABLE), RBP_OK);
    fclose(ftbl);
    rbp_scan_result_free(&res);

    char *tbl_text = read_text_file("rbp_test_sandbox/table.txt");
    ASSERT_TRUE(tbl_text != NULL);
    ASSERT_TRUE(strstr(tbl_text, "\\x1B[31mevil\\x0D\\x0A.txt") != NULL);
    ASSERT_TRUE(strchr(tbl_text, '\x1B') == NULL);
    free(tbl_text);
    (void)remove("rbp_test_sandbox/table.txt");
}

/* --- Test 8: Directory scanner, $R pairing, missing $R, SID extraction, symlink loop, output checks --- */
static void test_scanner_and_r_pairing(void) {
    const char *root = "rbp_test_sandbox";
    const char *sid_dir = "rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001";
    const char *r_subdir = "rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$RDIR02";

    make_dir_ignore_exists(root);
    make_dir_ignore_exists(sid_dir);
    make_dir_ignore_exists(r_subdir);

    /* Fixture 1: V1 with matching $R file */
    uint8_t v1[RBP_V1_CANONICAL_SIZE];
    memset(v1, 0, sizeof(v1));
    put_u64_le(v1, 0U, 1ULL);
    put_u64_le(v1, 8U, 13ULL);
    put_u64_le(v1, 16U, 133864385661234567ULL);
    (void)encode_utf8_to_utf16le("C:\\Temp\\matched.txt", v1 + 24U, RBP_V1_PATH_BYTES, true);

    ASSERT_TRUE(write_bytes_to_file("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$IMATCH1.txt", v1, sizeof(v1)));
    const uint8_t r_data[] = "hello world!\n";
    ASSERT_TRUE(write_bytes_to_file("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$RMATCH1.txt", r_data, sizeof(r_data) - 1U));

    /* Fixture 2: V2 with matching $R directory */
    uint8_t v2_dir[128];
    memset(v2_dir, 0, sizeof(v2_dir));
    size_t ulen = encode_utf8_to_utf16le("C:\\Temp\\DeletedFolder", v2_dir + 28U, sizeof(v2_dir) - 28U, true);
    put_u64_le(v2_dir, 0U, 2ULL);
    put_u64_le(v2_dir, 8U, 0ULL);
    put_u64_le(v2_dir, 16U, 133864385661234567ULL);
    put_u32_le(v2_dir, 24U, (uint32_t)(ulen / 2U));
    ASSERT_TRUE(write_bytes_to_file("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$IDIR02", v2_dir, 28U + ulen));

    /* Fixture 3: V2 with missing $R artifact & formula-like filename */
    uint8_t v2_miss[128];
    memset(v2_miss, 0, sizeof(v2_miss));
    size_t ulen2 = encode_utf8_to_utf16le("C:\\Temp\\=formula_deleted.csv", v2_miss + 28U, sizeof(v2_miss) - 28U, true);
    put_u64_le(v2_miss, 0U, 2ULL);
    put_u64_le(v2_miss, 8U, 2048ULL);
    put_u64_le(v2_miss, 16U, 133864385661234567ULL);
    put_u32_le(v2_miss, 24U, (uint32_t)(ulen2 / 2U));
    ASSERT_TRUE(write_bytes_to_file("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$IMISS03.csv", v2_miss, 28U + ulen2));

    /* Fixture 4: Corrupted $I file */
    const uint8_t bad_bytes[10] = { 9, 9, 9, 9, 9, 9, 9, 9, 9, 9 };
    ASSERT_TRUE(write_bytes_to_file("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$IBAD04.bin", bad_bytes, sizeof(bad_bytes)));

    /* Non-$I valid V1 file (skipped by default, parsed when include_all_files = true) */
    ASSERT_TRUE(write_bytes_to_file("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/extra_v1.bin", v1, sizeof(v1)));

#if !defined(_WIN32)
    /* Create a symlink loop back to root directory and a file symlink on POSIX */
    const char *loop_link = "rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/loop_back";
    const char *file_link = "rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$ILINK.txt";
    (void)unlink(loop_link);
    (void)unlink(file_link);
    ASSERT_TRUE(symlink("..", loop_link) == 0);
    ASSERT_TRUE(symlink("$IMATCH1.txt", file_link) == 0);

    /* Direct rbp_parse_file on symlink must return RBP_ERR_SYMLINK_SKIPPED */
    rbp_record_t sym_rec;
    ASSERT_EQ_U64(rbp_parse_file(file_link, &sym_rec), RBP_ERR_SYMLINK_SKIPPED);
#endif

    /* Non-recursive scan of root should find 0 records (everything is in SID subdir) */
    rbp_scan_options_t non_rec_opts;
    non_rec_opts.recursive = false;
    non_rec_opts.include_all_files = false;
    rbp_scan_result_t non_rec_res;
    rbp_scan_result_init(&non_rec_res);
    ASSERT_EQ_U64(rbp_scan_directory(root, &non_rec_opts, &non_rec_res), RBP_OK);
    ASSERT_EQ_U64(non_rec_res.record_count, 0ULL);
    rbp_scan_result_free(&non_rec_res);

    /* Recursive default ($I* only) scan */
    rbp_scan_options_t opts;
    opts.recursive = true;
    opts.include_all_files = false;

    rbp_scan_result_t res;
    rbp_scan_result_init(&res);
    ASSERT_EQ_U64(rbp_scan_directory(root, &opts, &res), RBP_OK);

    ASSERT_EQ_U64(res.record_count, 3ULL);
    ASSERT_TRUE(res.error_count >= 1U);
    ASSERT_TRUE(res.skipped_non_i_files >= 2U); /* $RMATCH1.txt + extra_v1.bin */
#if !defined(_WIN32)
    ASSERT_TRUE(res.skipped_symlinks >= 2U);
#endif

    bool saw_match_file = false;
    bool saw_match_dir = false;
    bool saw_missing = false;
    for (size_t i = 0U; i < res.record_count; ++i) {
        const rbp_record_t *r = &res.records[i];
        ASSERT_EQ_STR(r->inferred_sid, "S-1-5-21-0000000000-0000000000-0000000000-1001");
        if (strcmp(r->source_name, "$IMATCH1.txt") == 0) {
            ASSERT_TRUE(r->matching_r_found);
            ASSERT_EQ_U64(r->matching_r_status, RBP_R_FOUND_FILE);
            saw_match_file = true;
        } else if (strcmp(r->source_name, "$IDIR02") == 0) {
            ASSERT_TRUE(r->matching_r_found);
            ASSERT_EQ_U64(r->matching_r_status, RBP_R_FOUND_DIR);
            saw_match_dir = true;
        } else if (strcmp(r->source_name, "$IMISS03.csv") == 0) {
            ASSERT_TRUE(!r->matching_r_found);
            ASSERT_EQ_U64(r->matching_r_status, RBP_R_MISSING);
            ASSERT_TRUE(r->warnings.count >= 1U);
            saw_missing = true;
        }
    }
    ASSERT_TRUE(saw_match_file);
    ASSERT_TRUE(saw_match_dir);
    ASSERT_TRUE(saw_missing);

    /* Verify JSON and CSV output contents */
    FILE *fjson = fopen("rbp_test_sandbox/report.json", "wb");
    ASSERT_TRUE(fjson != NULL);
    ASSERT_EQ_U64(rbp_write_output(fjson, &res, RBP_FORMAT_JSON), RBP_OK);
    fclose(fjson);

    char *json_text = read_text_file("rbp_test_sandbox/report.json");
    ASSERT_TRUE(json_text != NULL);
    ASSERT_TRUE(strstr(json_text, "\"forensic_disclaimer\"") != NULL);
    ASSERT_TRUE(strstr(json_text, "\"$IMATCH1.txt\"") != NULL);
    ASSERT_TRUE(strstr(json_text, "\"found_directory\"") != NULL);
    ASSERT_TRUE(strstr(json_text, "\"missing\"") != NULL);
    free(json_text);

    FILE *fcsv = fopen("rbp_test_sandbox/report.csv", "wb");
    ASSERT_TRUE(fcsv != NULL);
    ASSERT_EQ_U64(rbp_write_output(fcsv, &res, RBP_FORMAT_CSV), RBP_OK);
    fclose(fcsv);

    char *csv_text = read_text_file("rbp_test_sandbox/report.csv");
    ASSERT_TRUE(csv_text != NULL);
    ASSERT_TRUE(strstr(csv_text, "\"'=formula_deleted.csv\"") != NULL);
    ASSERT_TRUE(strstr(csv_text, "found_file") != NULL);
    free(csv_text);

    rbp_scan_result_free(&res);

    /* Recursive scan with include_all_files = true should also parse extra_v1.bin */
    opts.include_all_files = true;
    rbp_scan_result_init(&res);
    ASSERT_EQ_U64(rbp_scan_directory(root, &opts, &res), RBP_OK);
    ASSERT_EQ_U64(res.record_count, 4ULL);
    rbp_scan_result_free(&res);

    /* Single-file mode on non-$I filename (e.g. sample.bin) */
    ASSERT_TRUE(write_bytes_to_file("rbp_test_sandbox/sample.bin", v1, sizeof(v1)));
    rbp_scan_result_init(&res);
    ASSERT_EQ_U64(rbp_scan_single_file("rbp_test_sandbox/sample.bin", &res), RBP_OK);
    ASSERT_EQ_U64(res.record_count, 1ULL);
    ASSERT_EQ_U64(res.records[0].matching_r_status, RBP_R_NOT_APPLICABLE);
    ASSERT_TRUE(res.records[0].inferred_sid == NULL);
    rbp_scan_result_free(&res);

    /* Cleanup temporary test files */
    (void)remove("rbp_test_sandbox/report.json");
    (void)remove("rbp_test_sandbox/report.csv");
    (void)remove("rbp_test_sandbox/sample.bin");
    (void)remove("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$IMATCH1.txt");
    (void)remove("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$RMATCH1.txt");
    (void)remove("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$IDIR02");
    (void)remove("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$IMISS03.csv");
    (void)remove("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/$IBAD04.bin");
    (void)remove("rbp_test_sandbox/S-1-5-21-0000000000-0000000000-0000000000-1001/extra_v1.bin");
#if !defined(_WIN32)
    (void)unlink(loop_link);
    (void)unlink(file_link);
    (void)rmdir(r_subdir);
    (void)rmdir(sid_dir);
    (void)rmdir(root);
#else
    (void)_rmdir(r_subdir);
    (void)_rmdir(sid_dir);
    (void)_rmdir(root);
#endif
}

/* --- Test 9: Verify committed synthetic samples directory --- */
static void test_committed_samples(void) {
#ifdef RBP_SOURCE_DIR
    char samples_dir[512];
    int n = snprintf(samples_dir, sizeof(samples_dir), "%s/samples", RBP_SOURCE_DIR);
    ASSERT_TRUE(n > 0 && (size_t)n < sizeof(samples_dir));

    rbp_scan_options_t opts;
    opts.recursive = true;
    opts.include_all_files = false;

    rbp_scan_result_t res;
    rbp_scan_result_init(&res);
    ASSERT_EQ_U64(rbp_scan_directory(samples_dir, &opts, &res), RBP_OK);
    ASSERT_EQ_U64(res.record_count, 3ULL);
    ASSERT_EQ_U64(res.error_count, 0ULL);
    rbp_scan_result_free(&res);
#endif
}

int main(void) {
    test_filetime_conversions();
    test_utf16_decoding();
    test_version1_fixtures();
    test_version2_fixtures();
    test_corrupted_and_malformed();
    test_sid_extraction();
    test_output_escaping();
    test_scanner_and_r_pairing();
    test_committed_samples();

    printf("Executed %d assertions, %d failed.\n", g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
