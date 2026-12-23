#ifndef RBP_TYPES_H
#define RBP_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Format constants derived from libyal/dtformats specification */
#define RBP_FORMAT_VERSION_1        1ULL
#define RBP_FORMAT_VERSION_2        2ULL

#define RBP_HEADER_COMMON_SIZE      24U   /* version(8) + size(8) + filetime(8) */
#define RBP_V1_PATH_BYTES           520U  /* 260 UTF-16LE code units */
#define RBP_V1_CANONICAL_SIZE       544U  /* 24 + 520 */
#define RBP_V2_HEADER_SIZE          28U   /* 24 + path_length(4) */

/* Safety bounds against memory exhaustion and integer overflow */
#define RBP_MAX_FILE_BYTES          (1024U * 1024U) /* 1 MiB */
#define RBP_MAX_V2_PATH_CHARS       65536U          /* 128 KiB UTF-16LE max */
#define RBP_MAX_RECURSION_DEPTH     64U
#define RBP_ISO8601_BUF_SIZE        36U             /* YYYY-MM-DDTHH:MM:SS.fffffffZ + NUL */

typedef enum rbp_status {
    RBP_OK = 0,
    RBP_ERR_INVALID_ARG,
    RBP_ERR_IO,
    RBP_ERR_FILE_TOO_LARGE,
    RBP_ERR_TRUNCATED,
    RBP_ERR_UNSUPPORTED_VERSION,
    RBP_ERR_INVALID_PATH_LENGTH,
    RBP_ERR_OUT_OF_MEMORY,
    RBP_ERR_SYMLINK_SKIPPED
} rbp_status_t;

typedef enum rbp_r_match_status {
    RBP_R_NOT_APPLICABLE = 0, /* Source filename does not follow $I<id> convention */
    RBP_R_MISSING,            /* Expected $R<id> artifact was not found in same directory */
    RBP_R_FOUND_FILE,         /* Matching $R<id> regular file exists */
    RBP_R_FOUND_DIR,          /* Matching $R<id> directory exists */
    RBP_R_FOUND_OTHER         /* Matching $R<id> exists (reparse point / other entry) */
} rbp_r_match_status_t;

typedef struct rbp_warning_list {
    char **items;
    size_t count;
    size_t capacity;
} rbp_warning_list_t;

typedef struct rbp_record {
    char *source_path;               /* Full or provided path to the $I artifact */
    char *source_name;               /* Basename of the $I artifact */
    uint64_t format_version;         /* 1 or 2 */
    uint64_t original_file_size;     /* Original deleted file/folder size in bytes */
    uint64_t raw_filetime;           /* Raw 64-bit Windows FILETIME value */
    bool deleted_time_valid;         /* True if FILETIME converted to valid ISO 8601 UTC */
    char deleted_time_utc[RBP_ISO8601_BUF_SIZE]; /* ISO 8601 UTC string or empty */
    char *original_path;             /* Original full path (UTF-8) */
    char *original_filename;         /* Extracted filename component (UTF-8) */
    char *inferred_sid;              /* SID inferred from parent folder name, or NULL */
    bool matching_r_found;           /* True if matching $R artifact exists */
    rbp_r_match_status_t matching_r_status;
    char *matching_r_path;           /* Path to matching $R artifact if found, else NULL */
    uint64_t source_file_size;       /* Actual size of the $I artifact file in bytes */
    rbp_warning_list_t warnings;     /* Non-fatal parse & forensic warnings */
} rbp_record_t;

typedef struct rbp_error_entry {
    char *source_path;
    rbp_status_t status;
    char *message;
} rbp_error_entry_t;

typedef struct rbp_scan_result {
    rbp_record_t *records;
    size_t record_count;
    size_t record_capacity;

    rbp_error_entry_t *errors;
    size_t error_count;
    size_t error_capacity;

    size_t skipped_symlinks;
    size_t skipped_non_i_files;
} rbp_scan_result_t;

const char *rbp_status_string(rbp_status_t status);
const char *rbp_format_label(uint64_t version);
const char *rbp_r_match_status_string(rbp_r_match_status_t status);

void rbp_record_init(rbp_record_t *rec);
void rbp_record_free(rbp_record_t *rec);
rbp_status_t rbp_record_add_warning(rbp_record_t *rec, const char *warning);

void rbp_scan_result_init(rbp_scan_result_t *res);
void rbp_scan_result_free(rbp_scan_result_t *res);
rbp_status_t rbp_scan_result_add_record(rbp_scan_result_t *res, rbp_record_t *rec);
rbp_status_t rbp_scan_result_add_error(rbp_scan_result_t *res, const char *path,
                                       rbp_status_t status, const char *message);

#ifdef __cplusplus
}
#endif

#endif /* RBP_TYPES_H */
