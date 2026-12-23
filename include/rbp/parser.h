#ifndef RBP_PARSER_H
#define RBP_PARSER_H

#include <stddef.h>
#include <stdint.h>
#include "rbp/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Parses an in-memory Windows Recycle Bin $I artifact buffer (Version 1 or Version 2).
 * Does not perform any filesystem I/O; safe for unit testing and fuzzing.
 * source_path may be NULL (for buffer-only parsing).
 */
rbp_status_t rbp_parse_buffer(const uint8_t *data, size_t size,
                              const char *source_path, rbp_record_t *out_record);

/*
 * Opens a source artifact strictly read-only, parses it, extracts inferred parent SID
 * if present, and checks for a matching $R artifact in the same directory without
 * modifying any files.
 */
rbp_status_t rbp_parse_file(const char *file_path, rbp_record_t *out_record);

/*
 * Extracts a Windows SID (e.g., S-1-5-21-...) from the parent/ancestor directory
 * components of file_path if syntactically valid.
 * Returns a newly allocated string (caller must free) or NULL if none found.
 * Note: A directory-derived SID is contextual metadata, not conclusive proof of user identity.
 */
char *rbp_extract_inferred_sid(const char *file_path);

/*
 * Extracts the filename component from a Windows or POSIX path (handles '\' and '/').
 * Returns a newly allocated string (caller must free).
 */
char *rbp_extract_filename(const char *path);

/*
 * Checks whether a basename follows the Windows Recycle Bin $I naming convention
 * (case-insensitive prefix "$I" with at least one following character).
 */
bool rbp_is_i_filename(const char *filename);

#ifdef __cplusplus
}
#endif

#endif /* RBP_PARSER_H */
