#include "rbp/utf16.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

static bool append_utf8_codepoint(uint32_t cp, char **buf, size_t *len, size_t *cap) {
    unsigned char encoded[4];
    size_t n = 0;

    if (cp <= 0x7FU) {
        encoded[0] = (unsigned char)cp;
        n = 1;
    } else if (cp <= 0x7FFU) {
        encoded[0] = (unsigned char)(0xC0U | (cp >> 6U));
        encoded[1] = (unsigned char)(0x80U | (cp & 0x3FU));
        n = 2;
    } else if (cp <= 0xFFFFU) {
        encoded[0] = (unsigned char)(0xE0U | (cp >> 12U));
        encoded[1] = (unsigned char)(0x80U | ((cp >> 6U) & 0x3FU));
        encoded[2] = (unsigned char)(0x80U | (cp & 0x3FU));
        n = 3;
    } else if (cp <= 0x10FFFFU) {
        encoded[0] = (unsigned char)(0xF0U | (cp >> 18U));
        encoded[1] = (unsigned char)(0x80U | ((cp >> 12U) & 0x3FU));
        encoded[2] = (unsigned char)(0x80U | ((cp >> 6U) & 0x3FU));
        encoded[3] = (unsigned char)(0x80U | (cp & 0x3FU));
        n = 4;
    } else {
        /* Fallback to U+FFFD */
        encoded[0] = 0xEFU;
        encoded[1] = 0xBFU;
        encoded[2] = 0xBDU;
        n = 3;
    }

    if (*len > SIZE_MAX - n - 1U) {
        return false;
    }
    size_t needed = *len + n + 1U;
    if (needed > *cap) {
        size_t new_cap = (*cap == 0U) ? 64U : *cap;
        while (new_cap < needed) {
            if (new_cap > SIZE_MAX / 2U) {
                new_cap = needed;
                break;
            }
            new_cap *= 2U;
        }
        char *grown = (char *)realloc(*buf, new_cap);
        if (grown == NULL) {
            return false;
        }
        *buf = grown;
        *cap = new_cap;
    }

    memcpy(*buf + *len, encoded, n);
    *len += n;
    (*buf)[*len] = '\0';
    return true;
}

bool rbp_utf16le_to_utf8(const uint8_t *data, size_t byte_len,
                         char **out_utf8, rbp_utf16_decode_info_t *out_info) {
    if (out_utf8 == NULL || (data == NULL && byte_len > 0U)) {
        return false;
    }
    *out_utf8 = NULL;

    rbp_utf16_decode_info_t info;
    memset(&info, 0, sizeof(info));

    if ((byte_len & 1U) != 0U) {
        info.had_trailing_odd_byte = true;
    }

    size_t unit_count = byte_len / 2U;
    size_t cap = (unit_count < 32U) ? 64U : (unit_count + 16U);
    if (cap < unit_count) {
        cap = unit_count;
    }

    char *buf = (char *)malloc(cap);
    if (buf == NULL) {
        return false;
    }
    buf[0] = '\0';
    size_t len = 0U;

    size_t i = 0U;
    while (i < unit_count) {
        size_t off = i * 2U;
        uint16_t u1 = (uint16_t)((uint16_t)data[off] | ((uint16_t)data[off + 1U] << 8U));

        if (u1 == 0x0000U) {
            info.found_nul = true;
            /* Inspect remaining bytes after NUL for forensic slack detection */
            for (size_t k = off + 2U; k < byte_len; ++k) {
                if (data[k] != 0x00U) {
                    info.had_non_zero_after_nul = true;
                    break;
                }
            }
            break;
        }

        uint32_t codepoint = 0U;
        if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
            /* High surrogate: requires valid following low surrogate */
            if (i + 1U < unit_count) {
                size_t next_off = (i + 1U) * 2U;
                uint16_t u2 = (uint16_t)((uint16_t)data[next_off] |
                                         ((uint16_t)data[next_off + 1U] << 8U));
                if (u2 >= 0xDC00U && u2 <= 0xDFFFU) {
                    codepoint = 0x10000U +
                                (((uint32_t)(u1 - 0xD800U) << 10U) |
                                 (uint32_t)(u2 - 0xDC00U));
                    i += 2U;
                    info.code_units_consumed += 2U;
                } else {
                    /* Unpaired high surrogate */
                    codepoint = 0xFFFDU;
                    info.had_invalid_surrogate = true;
                    i += 1U;
                    info.code_units_consumed += 1U;
                }
            } else {
                /* High surrogate at end of buffer */
                codepoint = 0xFFFDU;
                info.had_invalid_surrogate = true;
                i += 1U;
                info.code_units_consumed += 1U;
            }
        } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
            /* Unpaired low surrogate */
            codepoint = 0xFFFDU;
            info.had_invalid_surrogate = true;
            i += 1U;
            info.code_units_consumed += 1U;
        } else {
            codepoint = (uint32_t)u1;
            i += 1U;
            info.code_units_consumed += 1U;
        }

        if (!append_utf8_codepoint(codepoint, &buf, &len, &cap)) {
            free(buf);
            return false;
        }
    }

    *out_utf8 = buf;
    if (out_info != NULL) {
        *out_info = info;
    }
    return true;
}
