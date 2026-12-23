#ifndef RBP_SCANNER_H
#define RBP_SCANNER_H

#include <stdbool.h>
#include "rbp/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct rbp_scan_options {
    bool recursive;
    bool include_all_files; /* If false (default), directory mode only parses $I* files */
} rbp_scan_options_t;

/*
 * Scans a single file (any filename) and appends either a parsed record or error entry to result.
 */
rbp_status_t rbp_scan_single_file(const char *file_path, rbp_scan_result_t *result);

/*
 * Scans a directory for $I artifacts (optionally recursively).
 * Protects against symlink / reparse point cycles and excessive recursion depth.
 * Strictly read-only: never modifies, creates, or deletes files inside the scanned directory.
 */
rbp_status_t rbp_scan_directory(const char *dir_path, const rbp_scan_options_t *options,
                                rbp_scan_result_t *result);

#ifdef __cplusplus
}
#endif

#endif /* RBP_SCANNER_H */
