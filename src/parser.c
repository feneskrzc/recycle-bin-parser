#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "rbp/parser.h"
#include "rbp/filetime.h"
#include "rbp/utf16.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* Safe internal string duplication helpers (pure C17) */
static char *rbp_strdup_local(const char *s) {
    if (s == NULL) {
        return NULL;
    }
    size_t len = strlen(s);
    char *copy = (char *)malloc(len + 1U);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, s, len + 1U);
    return copy;
}

static char *rbp_strndup_local(const char *s, size_t n) {
    if (s == NULL) {
        return NULL;
    }
    char *copy = (char *)malloc(n + 1U);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, s, n);
    copy[n] = '\0';
    return copy;
}

/* Bounds-checked little-endian readers */
static bool read_u32_le(const uint8_t *buf, size_t len, size_t off, uint32_t *out) {
    if (buf == NULL || out == NULL || off > len || (len - off) < 4U) {
        return false;
    }
    *out = ((uint32_t)buf[off]) |
           ((uint32_t)buf[off + 1U] << 8U) |
           ((uint32_t)buf[off + 2U] << 16U) |
           ((uint32_t)buf[off + 3U] << 24U);
    return true;
}

static bool read_u64_le(const uint8_t *buf, size_t len, size_t off, uint64_t *out) {
    if (buf == NULL || out == NULL || off > len || (len - off) < 8U) {
        return false;
    }
    *out = ((uint64_t)buf[off]) |
           ((uint64_t)buf[off + 1U] << 8U) |
           ((uint64_t)buf[off + 2U] << 16U) |
           ((uint64_t)buf[off + 3U] << 24U) |
           ((uint64_t)buf[off + 4U] << 32U) |
           ((uint64_t)buf[off + 5U] << 40U) |
           ((uint64_t)buf[off + 6U] << 48U) |
           ((uint64_t)buf[off + 7U] << 56U);
    return true;
}

const char *rbp_status_string(rbp_status_t status) {
    switch (status) {
        case RBP_OK:                      return "OK";
        case RBP_ERR_INVALID_ARG:         return "Invalid argument";
        case RBP_ERR_IO:                  return "I/O error";
        case RBP_ERR_FILE_TOO_LARGE:      return "Artifact exceeds maximum supported size";
        case RBP_ERR_TRUNCATED:           return "Truncated artifact header or payload";
        case RBP_ERR_UNSUPPORTED_VERSION: return "Unsupported $I format version";
        case RBP_ERR_INVALID_PATH_LENGTH: return "Invalid Version 2 path length";
        case RBP_ERR_OUT_OF_MEMORY:       return "Out of memory";
        case RBP_ERR_SYMLINK_SKIPPED:     return "Symlink or reparse point skipped";
        default:                          return "Unknown error";
    }
}

const char *rbp_format_label(uint64_t version) {
    if (version == RBP_FORMAT_VERSION_1) {
        return "Version 1 (Windows Vista/7/8/8.1)";
    }
    if (version == RBP_FORMAT_VERSION_2) {
        return "Version 2 (Windows 10/11)";
    }
    return "Unknown";
}

const char *rbp_r_match_status_string(rbp_r_match_status_t status) {
    switch (status) {
        case RBP_R_NOT_APPLICABLE: return "not_applicable";
        case RBP_R_MISSING:        return "missing";
        case RBP_R_FOUND_FILE:     return "found_file";
        case RBP_R_FOUND_DIR:      return "found_directory";
        case RBP_R_FOUND_OTHER:    return "found_other";
        default:                   return "unknown";
    }
}

void rbp_record_init(rbp_record_t *rec) {
    if (rec == NULL) {
        return;
    }
    memset(rec, 0, sizeof(*rec));
    rec->matching_r_status = RBP_R_NOT_APPLICABLE;
}

void rbp_record_free(rbp_record_t *rec) {
    if (rec == NULL) {
        return;
    }
    free(rec->source_path);
    free(rec->source_name);
    free(rec->original_path);
    free(rec->original_filename);
    free(rec->inferred_sid);
    free(rec->matching_r_path);
    for (size_t i = 0U; i < rec->warnings.count; ++i) {
        free(rec->warnings.items[i]);
    }
    free(rec->warnings.items);
    memset(rec, 0, sizeof(*rec));
}

rbp_status_t rbp_record_add_warning(rbp_record_t *rec, const char *warning) {
    if (rec == NULL || warning == NULL) {
        return RBP_ERR_INVALID_ARG;
    }
    if (rec->warnings.count == rec->warnings.capacity) {
        size_t new_cap = (rec->warnings.capacity == 0U) ? 4U : rec->warnings.capacity * 2U;
        if (new_cap < rec->warnings.capacity || new_cap > SIZE_MAX / sizeof(char *)) {
            return RBP_ERR_OUT_OF_MEMORY;
        }
        char **grown = (char **)realloc(rec->warnings.items, new_cap * sizeof(char *));
        if (grown == NULL) {
            return RBP_ERR_OUT_OF_MEMORY;
        }
        rec->warnings.items = grown;
        rec->warnings.capacity = new_cap;
    }

    char *copy = rbp_strdup_local(warning);
    if (copy == NULL) {
        return RBP_ERR_OUT_OF_MEMORY;
    }
    rec->warnings.items[rec->warnings.count++] = copy;
    return RBP_OK;
}

void rbp_scan_result_init(rbp_scan_result_t *res) {
    if (res == NULL) {
        return;
    }
    memset(res, 0, sizeof(*res));
}

void rbp_scan_result_free(rbp_scan_result_t *res) {
    if (res == NULL) {
        return;
    }
    for (size_t i = 0U; i < res->record_count; ++i) {
        rbp_record_free(&res->records[i]);
    }
    free(res->records);

    for (size_t i = 0U; i < res->error_count; ++i) {
        free(res->errors[i].source_path);
        free(res->errors[i].message);
    }
    free(res->errors);
    memset(res, 0, sizeof(*res));
}

rbp_status_t rbp_scan_result_add_record(rbp_scan_result_t *res, rbp_record_t *rec) {
    if (res == NULL || rec == NULL) {
        return RBP_ERR_INVALID_ARG;
    }
    if (res->record_count == res->record_capacity) {
        size_t new_cap = (res->record_capacity == 0U) ? 8U : res->record_capacity * 2U;
        if (new_cap < res->record_capacity || new_cap > SIZE_MAX / sizeof(rbp_record_t)) {
            return RBP_ERR_OUT_OF_MEMORY;
        }
        rbp_record_t *grown = (rbp_record_t *)realloc(res->records, new_cap * sizeof(rbp_record_t));
        if (grown == NULL) {
            return RBP_ERR_OUT_OF_MEMORY;
        }
        res->records = grown;
        res->record_capacity = new_cap;
    }
    res->records[res->record_count++] = *rec;
    /* Ownership transferred to res; clear caller's struct without freeing */
    memset(rec, 0, sizeof(*rec));
    return RBP_OK;
}

rbp_status_t rbp_scan_result_add_error(rbp_scan_result_t *res, const char *path,
                                       rbp_status_t status, const char *message) {
    if (res == NULL) {
        return RBP_ERR_INVALID_ARG;
    }
    if (res->error_count == res->error_capacity) {
        size_t new_cap = (res->error_capacity == 0U) ? 4U : res->error_capacity * 2U;
        if (new_cap < res->error_capacity || new_cap > SIZE_MAX / sizeof(rbp_error_entry_t)) {
            return RBP_ERR_OUT_OF_MEMORY;
        }
        rbp_error_entry_t *grown = (rbp_error_entry_t *)realloc(
            res->errors, new_cap * sizeof(rbp_error_entry_t));
        if (grown == NULL) {
            return RBP_ERR_OUT_OF_MEMORY;
        }
        res->errors = grown;
        res->error_capacity = new_cap;
    }

    char *path_copy = rbp_strdup_local(path != NULL ? path : "");
    char *msg_copy = rbp_strdup_local(message != NULL ? message : rbp_status_string(status));
    if (path_copy == NULL || msg_copy == NULL) {
        free(path_copy);
        free(msg_copy);
        return RBP_ERR_OUT_OF_MEMORY;
    }

    res->errors[res->error_count].source_path = path_copy;
    res->errors[res->error_count].status = status;
    res->errors[res->error_count].message = msg_copy;
    res->error_count++;
    return RBP_OK;
}

bool rbp_is_i_filename(const char *filename) {
    if (filename == NULL) {
        return false;
    }
    return filename[0] == '$' &&
           (filename[1] == 'I' || filename[1] == 'i') &&
           filename[2] != '\0';
}

char *rbp_extract_filename(const char *path) {
    if (path == NULL) {
        return rbp_strdup_local("");
    }
    size_t len = strlen(path);
    /* Trim trailing slashes/backslashes unless the entire path is root */
    while (len > 1U && (path[len - 1U] == '\\' || path[len - 1U] == '/')) {
        len--;
    }

    size_t start = len;
    while (start > 0U && path[start - 1U] != '\\' && path[start - 1U] != '/') {
        start--;
    }
    return rbp_strndup_local(path + start, len - start);
}

/*
 * Validates Windows SID syntax per [MS-DTYP] 2.4.2.1:
 *   S-1-<identifier_authority>(-<sub_authority>){1,15}
 * where identifier_authority is a known Windows authority (0..18)
 * and each sub_authority is an unsigned 32-bit decimal integer (0..4294967295).
 */
static bool is_valid_sid_component(const char *seg, size_t len) {
    if (len < 7U || len > 184U) {
        return false;
    }
    if ((seg[0] != 'S' && seg[0] != 's') || seg[1] != '-' || seg[2] != '1' || seg[3] != '-') {
        return false;
    }

    size_t pos = 4U;
    size_t parts = 0U;
    while (pos < len) {
        size_t digits = 0U;
        uint64_t val = 0ULL;
        while (pos < len && seg[pos] >= '0' && seg[pos] <= '9') {
            uint64_t d = (uint64_t)(seg[pos] - '0');
            if (digits > 10U) {
                return false;
            }
            val = val * 10ULL + d;
            pos++;
            digits++;
        }
        if (digits == 0U) {
            return false;
        }
        if (parts == 0U) {
            /* Standard Windows SID identifier authorities are 0..18 */
            if (val > 18ULL) {
                return false;
            }
        } else {
            /* Sub-authorities are 32-bit unsigned integers (max 15 sub-authorities) */
            if (val > 4294967295ULL || parts > 15U) {
                return false;
            }
        }
        parts++;
        if (pos < len) {
            if (seg[pos] != '-') {
                return false;
            }
            pos++;
            if (pos == len) {
                return false; /* Trailing dash */
            }
        }
    }

    /* At least identifier authority + one sub-authority (e.g. S-1-5-18) */
    return parts >= 2U;
}

char *rbp_extract_inferred_sid(const char *file_path) {
    if (file_path == NULL || file_path[0] == '\0') {
        return NULL;
    }

    size_t len = strlen(file_path);
    /* Skip the filename itself; inspect parent/ancestor directories right-to-left */
    while (len > 0U && (file_path[len - 1U] == '\\' || file_path[len - 1U] == '/')) {
        len--;
    }
    while (len > 0U && file_path[len - 1U] != '\\' && file_path[len - 1U] != '/') {
        len--;
    }

    while (len > 0U) {
        while (len > 0U && (file_path[len - 1U] == '\\' || file_path[len - 1U] == '/')) {
            len--;
        }
        if (len == 0U) {
            break;
        }
        size_t seg_end = len;
        while (len > 0U && file_path[len - 1U] != '\\' && file_path[len - 1U] != '/') {
            len--;
        }
        size_t seg_start = len;
        size_t seg_len = seg_end - seg_start;

        if (is_valid_sid_component(file_path + seg_start, seg_len)) {
            char *sid = rbp_strndup_local(file_path + seg_start, seg_len);
            if (sid != NULL && sid[0] == 's') {
                sid[0] = 'S';
            }
            return sid;
        }
    }

    return NULL;
}

rbp_status_t rbp_parse_buffer(const uint8_t *data, size_t size,
                              const char *source_path, rbp_record_t *out_record) {
    if (out_record == NULL || (data == NULL && size > 0U)) {
        return RBP_ERR_INVALID_ARG;
    }

    rbp_record_init(out_record);
    out_record->source_file_size = (uint64_t)size;

    if (source_path != NULL) {
        out_record->source_path = rbp_strdup_local(source_path);
        out_record->source_name = rbp_extract_filename(source_path);
        out_record->inferred_sid = rbp_extract_inferred_sid(source_path);
        if (out_record->source_path == NULL || out_record->source_name == NULL) {
            rbp_record_free(out_record);
            return RBP_ERR_OUT_OF_MEMORY;
        }
    } else {
        out_record->source_path = rbp_strdup_local("<memory>");
        out_record->source_name = rbp_strdup_local("<memory>");
        if (out_record->source_path == NULL || out_record->source_name == NULL) {
            rbp_record_free(out_record);
            return RBP_ERR_OUT_OF_MEMORY;
        }
    }

    if (size > RBP_MAX_FILE_BYTES) {
        rbp_record_free(out_record);
        return RBP_ERR_FILE_TOO_LARGE;
    }

    if (size < RBP_HEADER_COMMON_SIZE) {
        rbp_record_free(out_record);
        return RBP_ERR_TRUNCATED;
    }

    uint64_t version = 0ULL;
    uint64_t orig_size = 0ULL;
    uint64_t raw_ft = 0ULL;

    if (!read_u64_le(data, size, 0U, &version) ||
        !read_u64_le(data, size, 8U, &orig_size) ||
        !read_u64_le(data, size, 16U, &raw_ft)) {
        rbp_record_free(out_record);
        return RBP_ERR_TRUNCATED;
    }

    if (version != RBP_FORMAT_VERSION_1 && version != RBP_FORMAT_VERSION_2) {
        rbp_record_free(out_record);
        return RBP_ERR_UNSUPPORTED_VERSION;
    }

    out_record->format_version = version;
    out_record->original_file_size = orig_size;
    out_record->raw_filetime = raw_ft;

    /* Convert FILETIME safely */
    if (rbp_filetime_to_iso8601(raw_ft, out_record->deleted_time_utc,
                                sizeof(out_record->deleted_time_utc))) {
        out_record->deleted_time_valid = true;
        if (raw_ft < RBP_FILETIME_VISTA_ERA) {
            if (rbp_record_add_warning(out_record,
                "Deletion timestamp predates Windows Vista (2006); possible clock skew or tampering") != RBP_OK) {
                rbp_record_free(out_record);
                return RBP_ERR_OUT_OF_MEMORY;
            }
        } else if (raw_ft >= RBP_FILETIME_YEAR_2100) {
            if (rbp_record_add_warning(out_record,
                "Deletion timestamp is in or after year 2100; possible clock skew or tampering") != RBP_OK) {
                rbp_record_free(out_record);
                return RBP_ERR_OUT_OF_MEMORY;
            }
        }
    } else {
        out_record->deleted_time_valid = false;
        out_record->deleted_time_utc[0] = '\0';
        const char *ts_warn = (raw_ft == 0ULL)
            ? "Windows FILETIME is zero (unset or corrupted deletion timestamp)"
            : "Windows FILETIME is out of valid ISO 8601 range (exceeds 9999-12-31T23:59:59.9999999Z)";
        if (rbp_record_add_warning(out_record, ts_warn) != RBP_OK) {
            rbp_record_free(out_record);
            return RBP_ERR_OUT_OF_MEMORY;
        }
    }

    const uint8_t *path_bytes = NULL;
    size_t path_byte_len = 0U;

    if (version == RBP_FORMAT_VERSION_1) {
        size_t avail = size - RBP_HEADER_COMMON_SIZE;
        if (size < RBP_V1_CANONICAL_SIZE) {
            if (rbp_record_add_warning(out_record,
                "Version 1 artifact is truncated (smaller than canonical 544 bytes)") != RBP_OK) {
                rbp_record_free(out_record);
                return RBP_ERR_OUT_OF_MEMORY;
            }
            path_byte_len = avail;
        } else {
            if (size > RBP_V1_CANONICAL_SIZE) {
                if (rbp_record_add_warning(out_record,
                    "Version 1 artifact contains trailing bytes beyond canonical 544-byte structure") != RBP_OK) {
                    rbp_record_free(out_record);
                    return RBP_ERR_OUT_OF_MEMORY;
                }
            }
            path_byte_len = RBP_V1_PATH_BYTES;
        }
        path_bytes = data + RBP_HEADER_COMMON_SIZE;
    } else {
        /* Version 2 */
        if (size < RBP_V2_HEADER_SIZE) {
            rbp_record_free(out_record);
            return RBP_ERR_TRUNCATED;
        }

        uint32_t declared_chars = 0U;
        if (!read_u32_le(data, size, 24U, &declared_chars)) {
            rbp_record_free(out_record);
            return RBP_ERR_TRUNCATED;
        }

        if (declared_chars == 0U || declared_chars > RBP_MAX_V2_PATH_CHARS) {
            rbp_record_free(out_record);
            return RBP_ERR_INVALID_PATH_LENGTH;
        }

        /* Overflow-safe byte length check against remaining payload bytes */
        size_t remaining = size - RBP_V2_HEADER_SIZE;
        if ((size_t)declared_chars > (remaining / 2U)) {
            rbp_record_free(out_record);
            return RBP_ERR_INVALID_PATH_LENGTH;
        }

        size_t declared_bytes = (size_t)declared_chars * 2U;

        if (remaining > declared_bytes) {
            if (rbp_record_add_warning(out_record,
                "Version 2 artifact contains trailing bytes after declared path length") != RBP_OK) {
                rbp_record_free(out_record);
                return RBP_ERR_OUT_OF_MEMORY;
            }
        }

        path_bytes = data + RBP_V2_HEADER_SIZE;
        path_byte_len = declared_bytes;
    }

    rbp_utf16_decode_info_t dec_info;
    if (!rbp_utf16le_to_utf8(path_bytes, path_byte_len, &out_record->original_path, &dec_info)) {
        rbp_record_free(out_record);
        return RBP_ERR_OUT_OF_MEMORY;
    }

    out_record->original_filename = rbp_extract_filename(out_record->original_path);
    if (out_record->original_filename == NULL) {
        rbp_record_free(out_record);
        return RBP_ERR_OUT_OF_MEMORY;
    }

    if (out_record->original_path[0] == '\0') {
        if (rbp_record_add_warning(out_record, "Decoded original path is empty") != RBP_OK) {
            rbp_record_free(out_record);
            return RBP_ERR_OUT_OF_MEMORY;
        }
    }

    if (!dec_info.found_nul && path_byte_len > 0U) {
        if (rbp_record_add_warning(out_record,
            "UTF-16LE path buffer is not NUL-terminated within declared bounds") != RBP_OK) {
            rbp_record_free(out_record);
            return RBP_ERR_OUT_OF_MEMORY;
        }
    }

    if (dec_info.had_trailing_odd_byte) {
        if (rbp_record_add_warning(out_record,
            "Path buffer has an odd byte length; trailing byte ignored") != RBP_OK) {
            rbp_record_free(out_record);
            return RBP_ERR_OUT_OF_MEMORY;
        }
    }

    if (dec_info.had_invalid_surrogate) {
        if (rbp_record_add_warning(out_record,
            "Malformed UTF-16LE surrogate sequence encountered; replaced with U+FFFD") != RBP_OK) {
            rbp_record_free(out_record);
            return RBP_ERR_OUT_OF_MEMORY;
        }
    }

    if (dec_info.had_non_zero_after_nul) {
        const char *slack_warn = (version == RBP_FORMAT_VERSION_1)
            ? "Non-zero slack bytes present after NUL terminator in Version 1 path buffer"
            : "Non-zero hidden bytes detected after embedded NUL terminator within Version 2 path buffer";
        if (rbp_record_add_warning(out_record, slack_warn) != RBP_OK) {
            rbp_record_free(out_record);
            return RBP_ERR_OUT_OF_MEMORY;
        }
    }

    return RBP_OK;
}

#if defined(_WIN32)
static wchar_t *utf8_to_wide_local(const char *utf8) {
    if (utf8 == NULL) {
        return NULL;
    }
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    if (needed <= 0) {
        /* Fallback without MB_ERR_INVALID_CHARS for legacy paths */
        needed = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
        if (needed <= 0) {
            return NULL;
        }
        wchar_t *wbuf = (wchar_t *)malloc((size_t)needed * sizeof(wchar_t));
        if (wbuf == NULL) {
            return NULL;
        }
        if (MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wbuf, needed) <= 0) {
            free(wbuf);
            return NULL;
        }
        return wbuf;
    }
    wchar_t *wbuf = (wchar_t *)malloc((size_t)needed * sizeof(wchar_t));
    if (wbuf == NULL) {
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, wbuf, needed) <= 0) {
        free(wbuf);
        return NULL;
    }
    return wbuf;
}
#endif

/*
 * Checks for the matching $R<id> artifact in the same directory as file_path,
 * strictly read-only without following symlinks or modifying evidence.
 */
static void check_matching_r_artifact(const char *file_path, rbp_record_t *rec) {
    if (file_path == NULL || rec == NULL || rec->source_name == NULL) {
        return;
    }

    if (!rbp_is_i_filename(rec->source_name)) {
        rec->matching_r_found = false;
        rec->matching_r_status = RBP_R_NOT_APPLICABLE;
        (void)rbp_record_add_warning(rec,
            "Source filename does not follow standard $I naming convention; $R pairing not applicable");
        return;
    }

    /* Build sibling path replacing "$I"/"$i" with "$R" (and try "$r" on case-sensitive FS) */
    size_t full_len = strlen(file_path);
    size_t name_len = strlen(rec->source_name);
    if (name_len > full_len) {
        return;
    }
    size_t dir_len = full_len - name_len;

    char *candidate = (char *)malloc(full_len + 1U);
    if (candidate == NULL) {
        return;
    }
    memcpy(candidate, file_path, full_len + 1U);
    candidate[dir_len + 1U] = 'R';

#if defined(_WIN32)
    wchar_t *w_cand = utf8_to_wide_local(candidate);
    if (w_cand != NULL) {
        DWORD attrs = GetFileAttributesW(w_cand);
        free(w_cand);
        if (attrs != INVALID_FILE_ATTRIBUTES) {
            rec->matching_r_found = true;
            rec->matching_r_path = candidate;
            if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
                rec->matching_r_status = RBP_R_FOUND_OTHER;
            } else if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
                rec->matching_r_status = RBP_R_FOUND_DIR;
            } else {
                rec->matching_r_status = RBP_R_FOUND_FILE;
            }
            return;
        }
    }
#else
    struct stat st;
    if (lstat(candidate, &st) == 0) {
        rec->matching_r_found = true;
        rec->matching_r_path = candidate;
        if (S_ISREG(st.st_mode)) {
            rec->matching_r_status = RBP_R_FOUND_FILE;
        } else if (S_ISDIR(st.st_mode)) {
            rec->matching_r_status = RBP_R_FOUND_DIR;
        } else {
            rec->matching_r_status = RBP_R_FOUND_OTHER;
        }
        return;
    }
    /* Case-sensitive filesystem fallback: check lowercase "$r" */
    candidate[dir_len + 1U] = 'r';
    if (lstat(candidate, &st) == 0) {
        rec->matching_r_found = true;
        rec->matching_r_path = candidate;
        if (S_ISREG(st.st_mode)) {
            rec->matching_r_status = RBP_R_FOUND_FILE;
        } else if (S_ISDIR(st.st_mode)) {
            rec->matching_r_status = RBP_R_FOUND_DIR;
        } else {
            rec->matching_r_status = RBP_R_FOUND_OTHER;
        }
        return;
    }
#endif

    free(candidate);
    rec->matching_r_found = false;
    rec->matching_r_status = RBP_R_MISSING;
    (void)rbp_record_add_warning(rec, "Matching $R data artifact not found in source directory");
}

rbp_status_t rbp_parse_file(const char *file_path, rbp_record_t *out_record) {
    if (file_path == NULL || out_record == NULL) {
        return RBP_ERR_INVALID_ARG;
    }
    rbp_record_init(out_record);

    uint8_t *buffer = NULL;
    size_t file_size = 0U;

#if defined(_WIN32)
    wchar_t *w_path = utf8_to_wide_local(file_path);
    if (w_path == NULL) {
        return RBP_ERR_IO;
    }

    /*
     * Open strictly read-only with FILE_FLAG_OPEN_REPARSE_POINT first to inspect
     * reparse tags without following symlinks/mount points (eliminates TOCTOU).
     */
    HANDLE hFile = CreateFileW(
        w_path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE) {
        free(w_path);
        return RBP_ERR_IO;
    }

    FILE_ATTRIBUTE_TAG_INFO tag_info;
    if (GetFileInformationByHandleEx(hFile, FileAttributeTagInfo, &tag_info, sizeof(tag_info))) {
        if ((tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
            if (tag_info.ReparseTag == IO_REPARSE_TAG_SYMLINK ||
                tag_info.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT) {
                CloseHandle(hFile);
                free(w_path);
                return RBP_ERR_SYMLINK_SKIPPED;
            }
            /* Non-symlink reparse point (e.g., cloud/dedup): reopen normally to read data */
            CloseHandle(hFile);
            hFile = CreateFileW(
                w_path,
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                NULL,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                NULL
            );
            if (hFile == INVALID_HANDLE_VALUE) {
                free(w_path);
                return RBP_ERR_IO;
            }
        }
    }
    free(w_path);

    BY_HANDLE_FILE_INFORMATION fi;
    if (!GetFileInformationByHandle(hFile, &fi) ||
        (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
        CloseHandle(hFile);
        return RBP_ERR_IO;
    }

    uint64_t size64 = ((uint64_t)fi.nFileSizeHigh << 32U) | (uint64_t)fi.nFileSizeLow;
    if (size64 > RBP_MAX_FILE_BYTES) {
        CloseHandle(hFile);
        return RBP_ERR_FILE_TOO_LARGE;
    }

    file_size = (size_t)size64;
    if (file_size > 0U) {
        buffer = (uint8_t *)malloc(file_size);
        if (buffer == NULL) {
            CloseHandle(hFile);
            return RBP_ERR_OUT_OF_MEMORY;
        }
        size_t total_read = 0U;
        while (total_read < file_size) {
            DWORD chunk = (DWORD)((file_size - total_read) > 65536U ? 65536U : (file_size - total_read));
            DWORD got = 0U;
            if (!ReadFile(hFile, buffer + total_read, chunk, &got, NULL)) {
                free(buffer);
                CloseHandle(hFile);
                return RBP_ERR_IO;
            }
            if (got == 0U) {
                break;
            }
            total_read += (size_t)got;
        }
        file_size = total_read;
    }
    CloseHandle(hFile);
#else
    int open_flags = O_RDONLY;
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
    int fd = open(file_path, open_flags);
    if (fd < 0) {
        if (errno == ELOOP) {
            return RBP_ERR_SYMLINK_SKIPPED;
        }
        return RBP_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return RBP_ERR_IO;
    }

    if (st.st_size < 0 || (uint64_t)st.st_size > RBP_MAX_FILE_BYTES) {
        close(fd);
        return RBP_ERR_FILE_TOO_LARGE;
    }

    file_size = (size_t)st.st_size;
    if (file_size > 0U) {
        buffer = (uint8_t *)malloc(file_size);
        if (buffer == NULL) {
            close(fd);
            return RBP_ERR_OUT_OF_MEMORY;
        }
        size_t total_read = 0U;
        while (total_read < file_size) {
            ssize_t got = read(fd, buffer + total_read, file_size - total_read);
            if (got < 0) {
                if (errno == EINTR) {
                    continue;
                }
                free(buffer);
                close(fd);
                return RBP_ERR_IO;
            }
            if (got == 0) {
                break;
            }
            total_read += (size_t)got;
        }
        file_size = total_read;
    }
    close(fd);
#endif

    rbp_status_t st_parse = rbp_parse_buffer(buffer, file_size, file_path, out_record);
    free(buffer);

    if (st_parse != RBP_OK) {
        return st_parse;
    }

    check_matching_r_artifact(file_path, out_record);
    return RBP_OK;
}
