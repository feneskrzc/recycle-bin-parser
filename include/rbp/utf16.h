#ifndef RBP_UTF16_H
#define RBP_UTF16_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct rbp_utf16_decode_info {
    bool found_nul;
    bool had_invalid_surrogate;
    bool had_trailing_odd_byte;
    bool had_non_zero_after_nul;
    size_t code_units_consumed; /* Excluding NUL terminator */
} rbp_utf16_decode_info_t;

/*
 * Decodes a UTF-16LE byte buffer up to the first U+0000 code unit (or end of buffer)
 * into a newly allocated NUL-terminated UTF-8 string.
 * Invalid/unpaired surrogates are replaced with U+FFFD (0xEF 0xBF 0xBD) and flagged.
 * Caller owns *out_utf8 and must free() it.
 * Returns true on success (even if empty string), false on allocation failure or invalid args.
 */
bool rbp_utf16le_to_utf8(const uint8_t *data, size_t byte_len,
                         char **out_utf8, rbp_utf16_decode_info_t *out_info);

#ifdef __cplusplus
}
#endif

#endif /* RBP_UTF16_H */
