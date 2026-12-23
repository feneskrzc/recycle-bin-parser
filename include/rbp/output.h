#ifndef RBP_OUTPUT_H
#define RBP_OUTPUT_H

#include <stdio.h>
#include "rbp/types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum rbp_output_format {
    RBP_FORMAT_TABLE = 0,
    RBP_FORMAT_JSON,
    RBP_FORMAT_CSV
} rbp_output_format_t;

/*
 * Writes scan results to the provided FILE stream in the requested format.
 * CSV output applies RFC 4180 escaping and spreadsheet formula injection neutralization.
 * JSON output applies RFC 8259 escaping and includes forensic caveats.
 */
rbp_status_t rbp_write_output(FILE *stream, const rbp_scan_result_t *result,
                              rbp_output_format_t format);

/*
 * Escapes and neutralizes a single CSV cell into a newly allocated string (caller frees).
 * Exposed for direct unit testing of CSV escaping and formula injection protection.
 */
char *rbp_csv_escape_field(const char *input, bool neutralize_formula);

/*
 * Escapes a string for JSON (without surrounding quotes) into a newly allocated string.
 * Exposed for direct unit testing.
 */
char *rbp_json_escape_string(const char *input);

#ifdef __cplusplus
}
#endif

#endif /* RBP_OUTPUT_H */
