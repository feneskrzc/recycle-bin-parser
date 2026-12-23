#include "rbp/output.h"
#include "rbp/version.h"

#include <inttypes.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static const char *RBP_FORENSIC_DISCLAIMER =
    "Parsed $I metadata and parent-directory SID values are contextual filesystem artifacts, "
    "not verified proof of user identity or who executed the deletion.";

static bool is_formula_trigger(unsigned char c) {
    return c == '=' || c == '+' || c == '-' || c == '@' || c == '\t' || c == '\r';
}

static bool needs_formula_neutralization(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    const unsigned char *u = (const unsigned char *)s;
    if (is_formula_trigger(u[0])) {
        return true;
    }

    /* Skip optional UTF-8 BOM and leading whitespace/control chars to detect obfuscated triggers */
    size_t i = 0U;
    if (u[0] == 0xEFU && u[1] == 0xBBU && u[2] == 0xBFU) {
        i = 3U;
    }
    while (u[i] == ' ' || u[i] == '\t' || u[i] == '\r' || u[i] == '\n' ||
           u[i] == '\v' || u[i] == '\f') {
        i++;
    }
    return u[i] != '\0' && (u[i] == '=' || u[i] == '+' || u[i] == '-' || u[i] == '@');
}

char *rbp_csv_escape_field(const char *input, bool neutralize_formula) {
    const char *s = (input != NULL) ? input : "";
    bool prefix_quote = neutralize_formula && needs_formula_neutralization(s);

    size_t extra_quotes = 0U;
    bool needs_quoting = false;
    size_t len = 0U;

    for (const char *p = s; *p != '\0'; ++p) {
        if (len == SIZE_MAX) {
            return NULL;
        }
        len++;
        if (*p == '"') {
            if (extra_quotes == SIZE_MAX) {
                return NULL;
            }
            extra_quotes++;
            needs_quoting = true;
        } else if (*p == ',' || *p == '\n' || *p == '\r') {
            needs_quoting = true;
        }
    }

    if (prefix_quote) {
        needs_quoting = true;
    }

    size_t overhead = (prefix_quote ? 1U : 0U) + (needs_quoting ? 2U : 0U) + 1U; /* includes NUL */
    if (len > SIZE_MAX - overhead || extra_quotes > SIZE_MAX - overhead - len) {
        return NULL;
    }
    size_t alloc_size = len + extra_quotes + overhead;

    char *out = (char *)malloc(alloc_size);
    if (out == NULL) {
        return NULL;
    }

    size_t pos = 0U;
    if (needs_quoting) {
        out[pos++] = '"';
    }
    if (prefix_quote) {
        out[pos++] = '\'';
    }
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] == '"') {
            out[pos++] = '"';
            out[pos++] = '"';
        } else {
            out[pos++] = s[i];
        }
    }
    if (needs_quoting) {
        out[pos++] = '"';
    }
    out[pos] = '\0';
    return out;
}

/*
 * Validates the length (1..4 bytes) of a UTF-8 sequence starting at u[i] (within len bytes).
 * Returns 0 if invalid, overlong, or UTF-16 surrogate range.
 */
static size_t valid_utf8_seq_len(const unsigned char *u, size_t len, size_t i) {
    unsigned char b0 = u[i];
    if (b0 < 0x80U) {
        return 1U;
    }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
        if (i + 1U < len && (u[i + 1U] & 0xC0U) == 0x80U) {
            return 2U;
        }
        return 0U;
    }
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
        if (i + 2U < len &&
            (u[i + 1U] & 0xC0U) == 0x80U &&
            (u[i + 2U] & 0xC0U) == 0x80U) {
            if (b0 == 0xE0U && u[i + 1U] < 0xA0U) { return 0U; } /* Overlong */
            if (b0 == 0xEDU && u[i + 1U] >= 0xA0U) { return 0U; } /* UTF-16 surrogate */
            return 3U;
        }
        return 0U;
    }
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
        if (i + 3U < len &&
            (u[i + 1U] & 0xC0U) == 0x80U &&
            (u[i + 2U] & 0xC0U) == 0x80U &&
            (u[i + 3U] & 0xC0U) == 0x80U) {
            if (b0 == 0xF0U && u[i + 1U] < 0x90U) { return 0U; } /* Overlong */
            if (b0 == 0xF4U && u[i + 1U] > 0x8FU) { return 0U; } /* > U+10FFFF */
            return 4U;
        }
        return 0U;
    }
    return 0U;
}

char *rbp_json_escape_string(const char *input) {
    const char *s = (input != NULL) ? input : "";
    const unsigned char *u = (const unsigned char *)s;
    size_t len = strlen(s);

    /* Worst case: every byte becomes \u00XX or \ufffd (6 bytes) */
    if (len > (SIZE_MAX - 1U) / 6U) {
        return NULL;
    }

    char *out = (char *)malloc(len * 6U + 1U);
    if (out == NULL) {
        return NULL;
    }

    static const char hex[] = "0123456789abcdef";
    size_t pos = 0U;

    for (size_t i = 0U; i < len; ) {
        unsigned char c = u[i];
        switch (c) {
            case '"':  out[pos++] = '\\'; out[pos++] = '"';  i++; break;
            case '\\': out[pos++] = '\\'; out[pos++] = '\\'; i++; break;
            case '\b': out[pos++] = '\\'; out[pos++] = 'b';  i++; break;
            case '\f': out[pos++] = '\\'; out[pos++] = 'f';  i++; break;
            case '\n': out[pos++] = '\\'; out[pos++] = 'n';  i++; break;
            case '\r': out[pos++] = '\\'; out[pos++] = 'r';  i++; break;
            case '\t': out[pos++] = '\\'; out[pos++] = 't';  i++; break;
            default:
                if (c < 0x20U) {
                    out[pos++] = '\\';
                    out[pos++] = 'u';
                    out[pos++] = '0';
                    out[pos++] = '0';
                    out[pos++] = hex[(c >> 4U) & 0x0FU];
                    out[pos++] = hex[c & 0x0FU];
                    i++;
                } else if (c < 0x80U) {
                    out[pos++] = (char)c;
                    i++;
                } else {
                    size_t seq_len = valid_utf8_seq_len(u, len, i);
                    if (seq_len > 0U) {
                        memcpy(out + pos, u + i, seq_len);
                        pos += seq_len;
                        i += seq_len;
                    } else {
                        /* Invalid UTF-8 byte from raw POSIX path -> RFC 8259 safe \ufffd */
                        memcpy(out + pos, "\\ufffd", 6U);
                        pos += 6U;
                        i++;
                    }
                }
                break;
        }
    }

    out[pos] = '\0';
    return out;
}

/*
 * Sanitizes untrusted strings before writing to terminal table output to prevent
 * ANSI/VT100 escape sequence injection, spoofing via \r/\b/\n, and C1 controls (U+0080..U+009F).
 */
static void fprint_sanitized_table_str(FILE *stream, const char *s) {
    if (s == NULL) {
        return;
    }
    const unsigned char *u = (const unsigned char *)s;
    size_t len = strlen(s);
    for (size_t i = 0U; i < len; ) {
        unsigned char c = u[i];
        if (c < 0x20U || c == 0x7FU) {
            fprintf(stream, "\\x%02X", (unsigned int)c);
            i++;
        } else if (c == 0xC2U && (i + 1U) < len && u[i + 1U] >= 0x80U && u[i + 1U] <= 0x9FU) {
            /* UTF-8 C1 control character (e.g., U+009B 8-bit CSI) */
            fprintf(stream, "\\u00%02X", (unsigned int)u[i + 1U]);
            i += 2U;
        } else {
            fputc((int)c, stream);
            i++;
        }
    }
}

static char *join_warnings(const rbp_warning_list_t *list) {
    if (list == NULL || list->count == 0U) {
        char *empty = (char *)malloc(1U);
        if (empty != NULL) {
            empty[0] = '\0';
        }
        return empty;
    }

    size_t total = 0U;
    const char *sep = " | ";
    size_t sep_len = 3U;

    for (size_t i = 0U; i < list->count; ++i) {
        size_t wlen = strlen(list->items[i]);
        if (total > SIZE_MAX - wlen - sep_len - 1U) {
            return NULL;
        }
        total += wlen + (i > 0U ? sep_len : 0U);
    }

    char *joined = (char *)malloc(total + 1U);
    if (joined == NULL) {
        return NULL;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < list->count; ++i) {
        if (i > 0U) {
            memcpy(joined + pos, sep, sep_len);
            pos += sep_len;
        }
        size_t wlen = strlen(list->items[i]);
        memcpy(joined + pos, list->items[i], wlen);
        pos += wlen;
    }
    joined[pos] = '\0';
    return joined;
}

static rbp_status_t write_table(FILE *stream, const rbp_scan_result_t *result) {
    fprintf(stream, "%s v%s (Windows Recycle Bin $I Forensics Parser)\n",
            RBP_PROJECT_NAME, RBP_VERSION_STRING);
    fprintf(stream, "Note: %s\n", RBP_FORENSIC_DISCLAIMER);
    fprintf(stream, "Parsed records: %zu | Errors/Skipped: %zu | Skipped symlinks/reparse points: %zu\n",
            result->record_count, result->error_count, result->skipped_symlinks);
    fprintf(stream, "================================================================================\n");

    for (size_t i = 0U; i < result->record_count; ++i) {
        const rbp_record_t *r = &result->records[i];
        fprintf(stream, "[Record %zu]\n", i + 1U);
        fputs("  Source Artifact     : ", stream);
        fprint_sanitized_table_str(stream, r->source_name != NULL ? r->source_name : "");
        fputc('\n', stream);

        fputs("  Source Path         : ", stream);
        fprint_sanitized_table_str(stream, r->source_path != NULL ? r->source_path : "");
        fputc('\n', stream);

        fprintf(stream, "  Format Version      : %" PRIu64 " (%s)\n",
                r->format_version, rbp_format_label(r->format_version));

        fputs("  Original Path       : ", stream);
        fprint_sanitized_table_str(stream, r->original_path != NULL ? r->original_path : "");
        fputc('\n', stream);

        fputs("  Original Filename   : ", stream);
        fprint_sanitized_table_str(stream, r->original_filename != NULL ? r->original_filename : "");
        fputc('\n', stream);

        fprintf(stream, "  Original File Size  : %" PRIu64 " bytes\n", r->original_file_size);
        fprintf(stream, "  Deleted Time (UTC)  : %s\n",
                r->deleted_time_valid ? r->deleted_time_utc : "INVALID");
        fprintf(stream, "  Raw FILETIME        : %" PRIu64 " (0x%016" PRIX64 ")\n",
                r->raw_filetime, r->raw_filetime);
        fprintf(stream, "  Parent Dir SID      : %s\n",
                r->inferred_sid != NULL ? r->inferred_sid : "(not detected)");

        fprintf(stream, "  Matching $R Found   : %s (%s)",
                r->matching_r_found ? "yes" : "no",
                rbp_r_match_status_string(r->matching_r_status));
        if (r->matching_r_path != NULL) {
            fputs(" -> ", stream);
            fprint_sanitized_table_str(stream, r->matching_r_path);
        }
        fputc('\n', stream);

        if (r->warnings.count == 0U) {
            fprintf(stream, "  Parse Warnings      : none\n");
        } else {
            fprintf(stream, "  Parse Warnings (%zu) :\n", r->warnings.count);
            for (size_t w = 0U; w < r->warnings.count; ++w) {
                fputs("    - ", stream);
                fprint_sanitized_table_str(stream, r->warnings.items[w]);
                fputc('\n', stream);
            }
        }
        fprintf(stream, "--------------------------------------------------------------------------------\n");
    }

    if (result->error_count > 0U) {
        fprintf(stream, "\nErrors / Skipped Entries (%zu):\n", result->error_count);
        for (size_t i = 0U; i < result->error_count; ++i) {
            const char *status_str = rbp_status_string(result->errors[i].status);
            fputs("  [!] ", stream);
            fprint_sanitized_table_str(stream, result->errors[i].source_path);
            fputs(" : ", stream);
            fprint_sanitized_table_str(stream, result->errors[i].message);
            if (strcmp(result->errors[i].message, status_str) != 0) {
                fprintf(stream, " (%s)", status_str);
            }
            fputc('\n', stream);
        }
    }

    return ferror(stream) ? RBP_ERR_IO : RBP_OK;
}

static rbp_status_t write_json_str(FILE *stream, const char *val) {
    if (val == NULL) {
        return (fputs("null", stream) != EOF) ? RBP_OK : RBP_ERR_IO;
    }
    char *esc = rbp_json_escape_string(val);
    if (esc == NULL) {
        return RBP_ERR_OUT_OF_MEMORY;
    }
    int rc = fprintf(stream, "\"%s\"", esc);
    free(esc);
    return (rc >= 0) ? RBP_OK : RBP_ERR_IO;
}

#define CHECK_JSON_STR(stream, val) do { \
    rbp_status_t _jst = write_json_str((stream), (val)); \
    if (_jst != RBP_OK) { return _jst; } \
} while (0)

static rbp_status_t write_json(FILE *stream, const rbp_scan_result_t *result) {
    fprintf(stream, "{\n");
    fprintf(stream, "  \"tool\": ");
    CHECK_JSON_STR(stream, RBP_PROJECT_NAME);
    fprintf(stream, ",\n  \"version\": ");
    CHECK_JSON_STR(stream, RBP_VERSION_STRING);
    fprintf(stream, ",\n  \"forensic_disclaimer\": ");
    CHECK_JSON_STR(stream, RBP_FORENSIC_DISCLAIMER);
    fprintf(stream, ",\n  \"summary\": {\n");
    fprintf(stream, "    \"parsed_records\": %zu,\n", result->record_count);
    fprintf(stream, "    \"errors\": %zu,\n", result->error_count);
    fprintf(stream, "    \"skipped_symlinks\": %zu,\n", result->skipped_symlinks);
    fprintf(stream, "    \"skipped_non_i_files\": %zu\n", result->skipped_non_i_files);
    fprintf(stream, "  },\n");
    fprintf(stream, "  \"records\": [\n");

    for (size_t i = 0U; i < result->record_count; ++i) {
        const rbp_record_t *r = &result->records[i];
        fprintf(stream, "    {\n");
        fprintf(stream, "      \"source_name\": ");
        CHECK_JSON_STR(stream, r->source_name);
        fprintf(stream, ",\n      \"source_path\": ");
        CHECK_JSON_STR(stream, r->source_path);
        fprintf(stream, ",\n      \"source_file_size\": %" PRIu64 ",\n", r->source_file_size);
        fprintf(stream, "      \"format_version\": %" PRIu64 ",\n", r->format_version);
        fprintf(stream, "      \"format_label\": ");
        CHECK_JSON_STR(stream, rbp_format_label(r->format_version));
        fprintf(stream, ",\n      \"original_path\": ");
        CHECK_JSON_STR(stream, r->original_path);
        fprintf(stream, ",\n      \"original_filename\": ");
        CHECK_JSON_STR(stream, r->original_filename);
        fprintf(stream, ",\n      \"original_file_size\": %" PRIu64 ",\n", r->original_file_size);
        fprintf(stream, "      \"deleted_time_utc\": ");
        CHECK_JSON_STR(stream, r->deleted_time_valid ? r->deleted_time_utc : NULL);
        fprintf(stream, ",\n      \"raw_filetime\": %" PRIu64 ",\n", r->raw_filetime);
        fprintf(stream, "      \"raw_filetime_hex\": \"0x%016" PRIX64 "\",\n", r->raw_filetime);
        fprintf(stream, "      \"inferred_parent_sid\": ");
        CHECK_JSON_STR(stream, r->inferred_sid);
        fprintf(stream, ",\n      \"matching_r_found\": %s,\n", r->matching_r_found ? "true" : "false");
        fprintf(stream, "      \"matching_r_status\": ");
        CHECK_JSON_STR(stream, rbp_r_match_status_string(r->matching_r_status));
        fprintf(stream, ",\n      \"matching_r_path\": ");
        CHECK_JSON_STR(stream, r->matching_r_path);
        fprintf(stream, ",\n      \"warnings\": [");

        for (size_t w = 0U; w < r->warnings.count; ++w) {
            if (w > 0U) {
                fprintf(stream, ", ");
            }
            CHECK_JSON_STR(stream, r->warnings.items[w]);
        }
        fprintf(stream, "]\n    }%s\n", (i + 1U < result->record_count) ? "," : "");
    }

    fprintf(stream, "  ],\n");
    fprintf(stream, "  \"errors\": [\n");
    for (size_t i = 0U; i < result->error_count; ++i) {
        fprintf(stream, "    {\n");
        fprintf(stream, "      \"source_path\": ");
        CHECK_JSON_STR(stream, result->errors[i].source_path);
        fprintf(stream, ",\n      \"status\": ");
        CHECK_JSON_STR(stream, rbp_status_string(result->errors[i].status));
        fprintf(stream, ",\n      \"message\": ");
        CHECK_JSON_STR(stream, result->errors[i].message);
        fprintf(stream, "\n    }%s\n", (i + 1U < result->error_count) ? "," : "");
    }
    fprintf(stream, "  ]\n}\n");

    return ferror(stream) ? RBP_ERR_IO : RBP_OK;
}

#undef CHECK_JSON_STR

static rbp_status_t write_csv(FILE *stream, const rbp_scan_result_t *result) {
    fprintf(stream,
            "source_name,source_path,format_version,original_filename,original_path,"
            "original_file_size,deleted_time_utc,raw_filetime,raw_filetime_hex,"
            "inferred_parent_sid,matching_r_found,matching_r_status,matching_r_path,warnings\n");

    for (size_t i = 0U; i < result->record_count; ++i) {
        const rbp_record_t *r = &result->records[i];
        char *joined_warn = join_warnings(&r->warnings);
        if (joined_warn == NULL) {
            return RBP_ERR_OUT_OF_MEMORY;
        }

        char *c_src_name = rbp_csv_escape_field(r->source_name, true);
        char *c_src_path = rbp_csv_escape_field(r->source_path, true);
        char *c_orig_name = rbp_csv_escape_field(r->original_filename, true);
        char *c_orig_path = rbp_csv_escape_field(r->original_path, true);
        char *c_del_time = rbp_csv_escape_field(r->deleted_time_valid ? r->deleted_time_utc : "", false);
        char *c_sid = rbp_csv_escape_field(r->inferred_sid != NULL ? r->inferred_sid : "", true);
        char *c_r_status = rbp_csv_escape_field(rbp_r_match_status_string(r->matching_r_status), false);
        char *c_r_path = rbp_csv_escape_field(r->matching_r_path != NULL ? r->matching_r_path : "", true);
        char *c_warn = rbp_csv_escape_field(joined_warn, true);
        free(joined_warn);

        if (c_src_name == NULL || c_src_path == NULL || c_orig_name == NULL ||
            c_orig_path == NULL || c_del_time == NULL || c_sid == NULL ||
            c_r_status == NULL || c_r_path == NULL || c_warn == NULL) {
            free(c_src_name);
            free(c_src_path);
            free(c_orig_name);
            free(c_orig_path);
            free(c_del_time);
            free(c_sid);
            free(c_r_status);
            free(c_r_path);
            free(c_warn);
            return RBP_ERR_OUT_OF_MEMORY;
        }

        fprintf(stream,
                "%s,%s,%" PRIu64 ",%s,%s,%" PRIu64 ",%s,%" PRIu64 ",0x%016" PRIX64 ",%s,%s,%s,%s,%s\n",
                c_src_name,
                c_src_path,
                r->format_version,
                c_orig_name,
                c_orig_path,
                r->original_file_size,
                c_del_time,
                r->raw_filetime,
                r->raw_filetime,
                c_sid,
                r->matching_r_found ? "true" : "false",
                c_r_status,
                c_r_path,
                c_warn);

        free(c_src_name);
        free(c_src_path);
        free(c_orig_name);
        free(c_orig_path);
        free(c_del_time);
        free(c_sid);
        free(c_r_status);
        free(c_r_path);
        free(c_warn);
    }

    return ferror(stream) ? RBP_ERR_IO : RBP_OK;
}

rbp_status_t rbp_write_output(FILE *stream, const rbp_scan_result_t *result,
                              rbp_output_format_t format) {
    if (stream == NULL || result == NULL) {
        return RBP_ERR_INVALID_ARG;
    }

    switch (format) {
        case RBP_FORMAT_TABLE: return write_table(stream, result);
        case RBP_FORMAT_JSON:  return write_json(stream, result);
        case RBP_FORMAT_CSV:   return write_csv(stream, result);
        default:               return RBP_ERR_INVALID_ARG;
    }
}
