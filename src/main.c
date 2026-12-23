#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "rbp/output.h"
#include "rbp/parser.h"
#include "rbp/scanner.h"
#include "rbp/types.h"
#include "rbp/version.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#else
#include <sys/stat.h>
#endif

static void print_usage(FILE *out) {
    fprintf(out,
            "Usage:\n"
            "  %s --file <path> [options]\n"
            "  %s --directory <path> [options]\n"
            "  %s --help | --version\n"
            "\n"
            "Options:\n"
            "  -f, --file <path>        Parse a single $I artifact file (read-only)\n"
            "  -d, --directory <path>   Scan a directory for $I* artifacts (read-only)\n"
            "  -r, --recursive          Recursively scan subdirectories (skips symlinks/reparse points)\n"
            "      --include-all        In directory mode, attempt to parse all regular files (not only $I*)\n"
            "  -F, --format <fmt>       Output format: table (default), json, csv\n"
            "  -o, --output <path>      Write report to output file instead of stdout\n"
            "  -h, --help               Show this help message and exit\n"
            "  -v, --version            Show version information and exit\n"
            "\n"
            "Forensic Notes:\n"
            "  - Source artifacts are opened strictly read-only and are never modified or restored.\n"
            "  - Parent-directory SID extraction is contextual and is not proof of deleter identity.\n"
            "  - CSV export neutralizes potential spreadsheet formula injection (=, +, -, @, TAB, CR).\n",
            RBP_PROJECT_NAME, RBP_PROJECT_NAME, RBP_PROJECT_NAME);
}

static void print_version(FILE *out) {
    fprintf(out, "%s %s\nAuthor: %s\nRepository: %s\n",
            RBP_PROJECT_NAME, RBP_VERSION_STRING, RBP_AUTHOR, RBP_REPOSITORY_URL);
}

static bool parse_format_arg(const char *arg, rbp_output_format_t *out_fmt) {
    if (strcmp(arg, "table") == 0) {
        *out_fmt = RBP_FORMAT_TABLE;
        return true;
    }
    if (strcmp(arg, "json") == 0) {
        *out_fmt = RBP_FORMAT_JSON;
        return true;
    }
    if (strcmp(arg, "csv") == 0) {
        *out_fmt = RBP_FORMAT_CSV;
        return true;
    }
    return false;
}

#if defined(_WIN32)
static wchar_t *utf8_to_wide_cli(const char *utf8) {
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    if (needed <= 0) {
        return NULL;
    }
    wchar_t *wpath = (wchar_t *)malloc((size_t)needed * sizeof(wchar_t));
    if (wpath == NULL) {
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wpath, needed) <= 0) {
        free(wpath);
        return NULL;
    }
    return wpath;
}

static bool paths_refer_to_same_file(const char *p1, const char *p2) {
    if (p1 == NULL || p2 == NULL) {
        return false;
    }
    if (strcmp(p1, p2) == 0) {
        return true;
    }
    wchar_t *w1 = utf8_to_wide_cli(p1);
    wchar_t *w2 = utf8_to_wide_cli(p2);
    if (w1 == NULL || w2 == NULL) {
        free(w1);
        free(w2);
        return false;
    }
    HANDLE h1 = CreateFileW(w1, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileW(w2, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(w1);
    free(w2);
    if (h1 == INVALID_HANDLE_VALUE || h2 == INVALID_HANDLE_VALUE) {
        if (h1 != INVALID_HANDLE_VALUE) { CloseHandle(h1); }
        if (h2 != INVALID_HANDLE_VALUE) { CloseHandle(h2); }
        return false;
    }
    BY_HANDLE_FILE_INFORMATION fi1;
    BY_HANDLE_FILE_INFORMATION fi2;
    bool same = false;
    if (GetFileInformationByHandle(h1, &fi1) && GetFileInformationByHandle(h2, &fi2)) {
        same = (fi1.dwVolumeSerialNumber == fi2.dwVolumeSerialNumber &&
                fi1.nFileIndexHigh == fi2.nFileIndexHigh &&
                fi1.nFileIndexLow == fi2.nFileIndexLow);
    }
    CloseHandle(h1);
    CloseHandle(h2);
    return same;
}

static FILE *open_output_file_utf8(const char *path) {
    wchar_t *wpath = utf8_to_wide_cli(path);
    if (wpath == NULL) {
        return NULL;
    }
    FILE *fp = _wfopen(wpath, L"wb");
    free(wpath);
    return fp;
}

static bool get_utf8_argv(int *out_argc, char ***out_argv) {
    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv == NULL || wargc <= 0) {
        return false;
    }

    char **uargv = (char **)calloc((size_t)wargc + 1U, sizeof(char *));
    if (uargv == NULL) {
        LocalFree(wargv);
        return false;
    }

    for (int i = 0; i < wargc; ++i) {
        int needed = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, NULL, 0, NULL, NULL);
        if (needed <= 0) {
            for (int k = 0; k < i; ++k) {
                free(uargv[k]);
            }
            free(uargv);
            LocalFree(wargv);
            return false;
        }
        uargv[i] = (char *)malloc((size_t)needed);
        if (uargv[i] == NULL ||
            WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, uargv[i], needed, NULL, NULL) <= 0) {
            for (int k = 0; k <= i; ++k) {
                free(uargv[k]);
            }
            free(uargv);
            LocalFree(wargv);
            return false;
        }
    }

    LocalFree(wargv);
    *out_argc = wargc;
    *out_argv = uargv;
    return true;
}

static void free_utf8_argv(int argc, char **argv) {
    if (argv == NULL) {
        return;
    }
    for (int i = 0; i < argc; ++i) {
        free(argv[i]);
    }
    free(argv);
}
#else
static bool paths_refer_to_same_file(const char *p1, const char *p2) {
    if (p1 == NULL || p2 == NULL) {
        return false;
    }
    if (strcmp(p1, p2) == 0) {
        return true;
    }
    struct stat st1;
    struct stat st2;
    if (stat(p1, &st1) != 0 || stat(p2, &st2) != 0) {
        return false;
    }
    return st1.st_dev == st2.st_dev && st1.st_ino == st2.st_ino;
}
#endif

static int run_cli(int argc, char **argv) {
    const char *file_path = NULL;
    const char *dir_path = NULL;
    const char *output_path = NULL;
    rbp_output_format_t format = RBP_FORMAT_TABLE;
    rbp_scan_options_t options;
    options.recursive = false;
    options.include_all_files = false;

    if (argc <= 1) {
        print_usage(stderr);
        return 2;
    }

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            print_usage(stdout);
            return 0;
        } else if (strcmp(arg, "--version") == 0 || strcmp(arg, "-v") == 0) {
            print_version(stdout);
            return 0;
        } else if (strcmp(arg, "--file") == 0 || strcmp(arg, "-f") == 0) {
            if (file_path != NULL) {
                fprintf(stderr, "Error: --file specified more than once.\n");
                return 2;
            }
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: %s requires a file path argument.\n", arg);
                return 2;
            }
            file_path = argv[++i];
        } else if (strcmp(arg, "--directory") == 0 || strcmp(arg, "-d") == 0) {
            if (dir_path != NULL) {
                fprintf(stderr, "Error: --directory specified more than once.\n");
                return 2;
            }
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: %s requires a directory path argument.\n", arg);
                return 2;
            }
            dir_path = argv[++i];
        } else if (strcmp(arg, "--recursive") == 0 || strcmp(arg, "-r") == 0) {
            options.recursive = true;
        } else if (strcmp(arg, "--include-all") == 0) {
            options.include_all_files = true;
        } else if (strcmp(arg, "--format") == 0 || strcmp(arg, "-F") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: %s requires a format (table, json, csv).\n", arg);
                return 2;
            }
            if (!parse_format_arg(argv[++i], &format)) {
                fprintf(stderr, "Error: unsupported format '%s'. Expected table, json, or csv.\n", argv[i]);
                return 2;
            }
        } else if (strcmp(arg, "--output") == 0 || strcmp(arg, "-o") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: %s requires an output file path.\n", arg);
                return 2;
            }
            output_path = argv[++i];
        } else {
            fprintf(stderr, "Error: unrecognized argument '%s'. Use --help for usage.\n", arg);
            return 2;
        }
    }

    if (file_path != NULL && dir_path != NULL) {
        fprintf(stderr, "Error: specify either --file or --directory, not both.\n");
        return 2;
    }
    if (file_path == NULL && dir_path == NULL) {
        fprintf(stderr, "Error: either --file or --directory is required.\n");
        return 2;
    }
    if (file_path != NULL && (options.recursive || options.include_all_files)) {
        fprintf(stderr, "Error: --recursive and --include-all are only valid with --directory.\n");
        return 2;
    }
    if (file_path != NULL && output_path != NULL && paths_refer_to_same_file(file_path, output_path)) {
        fprintf(stderr, "Error: --output path must not overwrite the source evidence file.\n");
        return 2;
    }

    rbp_scan_result_t result;
    rbp_scan_result_init(&result);

    rbp_status_t scan_st = RBP_OK;
    if (file_path != NULL) {
        scan_st = rbp_scan_single_file(file_path, &result);
    } else {
        scan_st = rbp_scan_directory(dir_path, &options, &result);
    }

    FILE *out_stream = stdout;
    bool close_out = false;
    if (output_path != NULL) {
#if defined(_WIN32)
        out_stream = open_output_file_utf8(output_path);
#else
        out_stream = fopen(output_path, "wb");
#endif
        if (out_stream == NULL) {
            fprintf(stderr, "Error: failed to open output file '%s' for writing.\n", output_path);
            rbp_scan_result_free(&result);
            return 1;
        }
        close_out = true;
    }

    rbp_status_t out_st = rbp_write_output(out_stream, &result, format);

    if (close_out) {
        if (fclose(out_stream) != 0) {
            out_st = RBP_ERR_IO;
        }
    }

    /* Report errors on stderr if writing structured output or redirecting to output file */
    if (result.error_count > 0U && (format != RBP_FORMAT_TABLE || output_path != NULL)) {
        for (size_t i = 0U; i < result.error_count; ++i) {
            const char *status_str = rbp_status_string(result.errors[i].status);
            if (strcmp(result.errors[i].message, status_str) == 0) {
                fprintf(stderr, "Warning/Error [%s]: %s\n",
                        status_str, result.errors[i].source_path);
            } else {
                fprintf(stderr, "Warning/Error [%s]: %s (%s)\n",
                        status_str, result.errors[i].source_path, result.errors[i].message);
            }
        }
    }

    int exit_code = 0;
    if (out_st != RBP_OK) {
        fprintf(stderr, "Error: failed to write output (%s).\n", rbp_status_string(out_st));
        exit_code = 1;
    } else if (scan_st != RBP_OK) {
        exit_code = 1;
    }

    rbp_scan_result_free(&result);
    return exit_code;
}

int main(int argc, char **argv) {
#if defined(_WIN32)
    UINT prev_cp = GetConsoleOutputCP();
    SetConsoleOutputCP(CP_UTF8);
    int rc = 0;
    int uargc = 0;
    char **uargv = NULL;
    if (get_utf8_argv(&uargc, &uargv)) {
        rc = run_cli(uargc, uargv);
        free_utf8_argv(uargc, uargv);
    } else {
        rc = run_cli(argc, argv);
    }
    if (prev_cp != 0U) {
        SetConsoleOutputCP(prev_cp);
    }
    return rc;
#else
    return run_cli(argc, argv);
#endif
}
