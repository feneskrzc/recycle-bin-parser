#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "rbp/scanner.h"
#include "rbp/parser.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

typedef struct rbp_dir_id {
    uint64_t dev;
    uint64_t ino;
} rbp_dir_id_t;

typedef struct rbp_visited_set {
    rbp_dir_id_t *items;
    size_t count;
    size_t capacity;
} rbp_visited_set_t;

typedef enum rbp_visited_add_result {
    RBP_VISITED_ADDED = 0,
    RBP_VISITED_EXISTS,
    RBP_VISITED_OOM
} rbp_visited_add_result_t;

static void visited_set_free(rbp_visited_set_t *set) {
    free(set->items);
    set->items = NULL;
    set->count = 0U;
    set->capacity = 0U;
}

static bool visited_set_contains(const rbp_visited_set_t *set, uint64_t dev, uint64_t ino) {
    for (size_t i = 0U; i < set->count; ++i) {
        if (set->items[i].dev == dev && set->items[i].ino == ino) {
            return true;
        }
    }
    return false;
}

static rbp_visited_add_result_t visited_set_add(rbp_visited_set_t *set, uint64_t dev, uint64_t ino) {
    if (visited_set_contains(set, dev, ino)) {
        return RBP_VISITED_EXISTS;
    }
    if (set->count == set->capacity) {
        size_t new_cap = (set->capacity == 0U) ? 16U : set->capacity * 2U;
        if (new_cap < set->capacity || new_cap > SIZE_MAX / sizeof(rbp_dir_id_t)) {
            return RBP_VISITED_OOM;
        }
        rbp_dir_id_t *grown = (rbp_dir_id_t *)realloc(set->items, new_cap * sizeof(rbp_dir_id_t));
        if (grown == NULL) {
            return RBP_VISITED_OOM;
        }
        set->items = grown;
        set->capacity = new_cap;
    }
    set->items[set->count].dev = dev;
    set->items[set->count].ino = ino;
    set->count++;
    return RBP_VISITED_ADDED;
}

static char *join_path(const char *dir, const char *name) {
    size_t dlen = strlen(dir);
    size_t nlen = strlen(name);
    bool has_sep = (dlen > 0U && (dir[dlen - 1U] == '/' || dir[dlen - 1U] == '\\'));
    size_t sep_len = has_sep ? 0U : 1U;

    if (dlen > SIZE_MAX - nlen - sep_len - 1U) {
        return NULL;
    }
    char *out = (char *)malloc(dlen + sep_len + nlen + 1U);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, dir, dlen);
    if (!has_sep) {
#if defined(_WIN32)
        out[dlen] = '\\';
#else
        out[dlen] = '/';
#endif
    }
    memcpy(out + dlen + sep_len, name, nlen + 1U);
    return out;
}

static int compare_records_by_source(const void *a, const void *b) {
    const rbp_record_t *ra = (const rbp_record_t *)a;
    const rbp_record_t *rb = (const rbp_record_t *)b;
    const char *pa = ra->source_path != NULL ? ra->source_path : "";
    const char *pb = rb->source_path != NULL ? rb->source_path : "";
    return strcmp(pa, pb);
}

rbp_status_t rbp_scan_single_file(const char *file_path, rbp_scan_result_t *result) {
    if (file_path == NULL || result == NULL) {
        return RBP_ERR_INVALID_ARG;
    }

    rbp_record_t rec;
    rbp_record_init(&rec);
    rbp_status_t st = rbp_parse_file(file_path, &rec);
    if (st == RBP_OK) {
        rbp_status_t add_st = rbp_scan_result_add_record(result, &rec);
        if (add_st != RBP_OK) {
            rbp_record_free(&rec);
            return add_st;
        }
        return RBP_OK;
    }

    rbp_record_free(&rec);
    if (st == RBP_ERR_SYMLINK_SKIPPED) {
        result->skipped_symlinks++;
    }
    (void)rbp_scan_result_add_error(result, file_path, st, rbp_status_string(st));
    return st;
}

#if defined(_WIN32)

static wchar_t *utf8_to_wide_scan(const char *utf8) {
    if (utf8 == NULL) {
        return NULL;
    }
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    if (needed <= 0) {
        return NULL;
    }
    wchar_t *w = (wchar_t *)malloc((size_t)needed * sizeof(wchar_t));
    if (w == NULL) {
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, 0, utf8, -1, w, needed) <= 0) {
        free(w);
        return NULL;
    }
    return w;
}

static char *wide_to_utf8_scan(const wchar_t *wide) {
    if (wide == NULL) {
        return NULL;
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (needed <= 0) {
        return NULL;
    }
    char *u = (char *)malloc((size_t)needed);
    if (u == NULL) {
        return NULL;
    }
    if (WideCharToMultiByte(CP_UTF8, 0, wide, -1, u, needed, NULL, NULL) <= 0) {
        free(u);
        return NULL;
    }
    return u;
}

static bool get_win_dir_id(const wchar_t *wdir, bool follow_reparse,
                           uint64_t *out_dev, uint64_t *out_ino) {
    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (!follow_reparse) {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    HANDLE h = CreateFileW(
        wdir,
        0, /* Query metadata only, strictly read-only */
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        flags,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION fi;
    bool ok = GetFileInformationByHandle(h, &fi) != 0;
    CloseHandle(h);
    if (!ok) {
        return false;
    }
    *out_dev = (uint64_t)fi.dwVolumeSerialNumber;
    *out_ino = ((uint64_t)fi.nFileIndexHigh << 32U) | (uint64_t)fi.nFileIndexLow;
    return true;
}

static rbp_status_t scan_dir_recursive(const char *dir_path,
                                       const rbp_scan_options_t *options,
                                       unsigned int depth,
                                       rbp_visited_set_t *visited,
                                       rbp_scan_result_t *result) {
    if (depth > RBP_MAX_RECURSION_DEPTH) {
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_SYMLINK_SKIPPED,
                                        "Maximum recursion depth exceeded; skipping subtree");
        return RBP_OK;
    }

    wchar_t *wdir = utf8_to_wide_scan(dir_path);
    if (wdir == NULL) {
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_IO, "Failed to decode directory path");
        return RBP_ERR_IO;
    }

    DWORD dir_attrs = GetFileAttributesW(wdir);
    if (dir_attrs == INVALID_FILE_ATTRIBUTES || (dir_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0U) {
        free(wdir);
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_IO, "Directory does not exist or is inaccessible");
        return RBP_ERR_IO;
    }

    if (depth > 0U && (dir_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        free(wdir);
        result->skipped_symlinks++;
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_SYMLINK_SKIPPED,
                                        "Reparse point / junction / symlink directory skipped");
        return RBP_OK;
    }

    uint64_t dev = 0ULL;
    uint64_t ino = 0ULL;
    if (get_win_dir_id(wdir, depth == 0U, &dev, &ino)) {
        rbp_visited_add_result_t add_res = visited_set_add(visited, dev, ino);
        if (add_res == RBP_VISITED_OOM) {
            free(wdir);
            return RBP_ERR_OUT_OF_MEMORY;
        }
        if (add_res == RBP_VISITED_EXISTS) {
            free(wdir);
            result->skipped_symlinks++;
            (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_SYMLINK_SKIPPED,
                                            "Directory cycle detected; skipping already visited directory");
            return RBP_OK;
        }
    }

    char *pattern_utf8 = join_path(dir_path, "*");
    free(wdir);
    if (pattern_utf8 == NULL) {
        return RBP_ERR_OUT_OF_MEMORY;
    }
    wchar_t *wpattern = utf8_to_wide_scan(pattern_utf8);
    free(pattern_utf8);
    if (wpattern == NULL) {
        return RBP_ERR_IO;
    }

    WIN32_FIND_DATAW ffd;
    HANDLE hFind = FindFirstFileW(wpattern, &ffd);
    free(wpattern);
    if (hFind == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND) {
            return RBP_OK;
        }
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_IO, "Unable to enumerate directory");
        return (depth == 0U) ? RBP_ERR_IO : RBP_OK;
    }

    rbp_status_t final_status = RBP_OK;

    do {
        if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) {
            continue;
        }

        char *entry_name = wide_to_utf8_scan(ffd.cFileName);
        if (entry_name == NULL) {
            continue;
        }
        char *entry_path = join_path(dir_path, entry_name);
        if (entry_path == NULL) {
            free(entry_name);
            FindClose(hFind);
            return RBP_ERR_OUT_OF_MEMORY;
        }

        bool is_reparse = (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U;
        bool is_dir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U;
        bool is_link_reparse = is_reparse &&
            (is_dir ||
             ffd.dwReserved0 == IO_REPARSE_TAG_SYMLINK ||
             ffd.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT);

        if (is_link_reparse) {
            result->skipped_symlinks++;
            (void)rbp_scan_result_add_error(result, entry_path, RBP_ERR_SYMLINK_SKIPPED,
                                            "Reparse point / symlink skipped");
        } else if (is_dir) {
            if (options != NULL && options->recursive) {
                rbp_status_t sub_st = scan_dir_recursive(entry_path, options, depth + 1U, visited, result);
                if (sub_st == RBP_ERR_OUT_OF_MEMORY) {
                    free(entry_path);
                    free(entry_name);
                    FindClose(hFind);
                    return RBP_ERR_OUT_OF_MEMORY;
                }
            }
        } else {
            bool include_all = (options != NULL && options->include_all_files);
            if (include_all || rbp_is_i_filename(entry_name)) {
                rbp_status_t file_st = rbp_scan_single_file(entry_path, result);
                if (file_st == RBP_ERR_OUT_OF_MEMORY) {
                    free(entry_path);
                    free(entry_name);
                    FindClose(hFind);
                    return RBP_ERR_OUT_OF_MEMORY;
                }
            } else {
                result->skipped_non_i_files++;
            }
        }

        free(entry_path);
        free(entry_name);
    } while (FindNextFileW(hFind, &ffd) != 0);

    FindClose(hFind);
    return final_status;
}

#else /* POSIX */

static rbp_status_t scan_dir_recursive(const char *dir_path,
                                       const rbp_scan_options_t *options,
                                       unsigned int depth,
                                       rbp_visited_set_t *visited,
                                       rbp_scan_result_t *result) {
    if (depth > RBP_MAX_RECURSION_DEPTH) {
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_SYMLINK_SKIPPED,
                                        "Maximum recursion depth exceeded; skipping subtree");
        return RBP_OK;
    }

    struct stat dir_st;
    if (lstat(dir_path, &dir_st) != 0) {
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_IO, "Directory does not exist or is inaccessible");
        return RBP_ERR_IO;
    }

    if (depth > 0U && S_ISLNK(dir_st.st_mode)) {
        result->skipped_symlinks++;
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_SYMLINK_SKIPPED,
                                        "Symlink directory skipped");
        return RBP_OK;
    }

    /* For root directory (depth == 0), allow passing a symlinked path explicitly only if target is a directory */
    if (depth == 0U && S_ISLNK(dir_st.st_mode)) {
        if (stat(dir_path, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
            (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_IO, "Path is not a valid directory");
            return RBP_ERR_IO;
        }
    } else if (!S_ISDIR(dir_st.st_mode)) {
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_IO, "Path is not a directory");
        return RBP_ERR_IO;
    }

    rbp_visited_add_result_t add_res = visited_set_add(visited, (uint64_t)dir_st.st_dev, (uint64_t)dir_st.st_ino);
    if (add_res == RBP_VISITED_OOM) {
        return RBP_ERR_OUT_OF_MEMORY;
    }
    if (add_res == RBP_VISITED_EXISTS) {
        result->skipped_symlinks++;
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_SYMLINK_SKIPPED,
                                        "Directory cycle detected; skipping already visited directory");
        return RBP_OK;
    }

    DIR *dir = opendir(dir_path);
    if (dir == NULL) {
        (void)rbp_scan_result_add_error(result, dir_path, RBP_ERR_IO, "Unable to open directory");
        return (depth == 0U) ? RBP_ERR_IO : RBP_OK;
    }

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }

        char *entry_path = join_path(dir_path, ent->d_name);
        if (entry_path == NULL) {
            closedir(dir);
            return RBP_ERR_OUT_OF_MEMORY;
        }

        struct stat st;
        if (lstat(entry_path, &st) != 0) {
            (void)rbp_scan_result_add_error(result, entry_path, RBP_ERR_IO, "Failed to stat entry");
            free(entry_path);
            continue;
        }

        if (S_ISLNK(st.st_mode)) {
            result->skipped_symlinks++;
            (void)rbp_scan_result_add_error(result, entry_path, RBP_ERR_SYMLINK_SKIPPED,
                                            "Symbolic link skipped to prevent traversal loops");
        } else if (S_ISDIR(st.st_mode)) {
            if (options != NULL && options->recursive) {
                rbp_status_t sub_st = scan_dir_recursive(entry_path, options, depth + 1U, visited, result);
                if (sub_st == RBP_ERR_OUT_OF_MEMORY) {
                    free(entry_path);
                    closedir(dir);
                    return RBP_ERR_OUT_OF_MEMORY;
                }
            }
        } else if (S_ISREG(st.st_mode)) {
            bool include_all = (options != NULL && options->include_all_files);
            if (include_all || rbp_is_i_filename(ent->d_name)) {
                rbp_status_t file_st = rbp_scan_single_file(entry_path, result);
                if (file_st == RBP_ERR_OUT_OF_MEMORY) {
                    free(entry_path);
                    closedir(dir);
                    return RBP_ERR_OUT_OF_MEMORY;
                }
            } else {
                result->skipped_non_i_files++;
            }
        }

        free(entry_path);
    }

    closedir(dir);
    return RBP_OK;
}

#endif

rbp_status_t rbp_scan_directory(const char *dir_path, const rbp_scan_options_t *options,
                                rbp_scan_result_t *result) {
    if (dir_path == NULL || result == NULL) {
        return RBP_ERR_INVALID_ARG;
    }

    rbp_visited_set_t visited;
    visited.items = NULL;
    visited.count = 0U;
    visited.capacity = 0U;

    rbp_status_t st = scan_dir_recursive(dir_path, options, 0U, &visited, result);
    visited_set_free(&visited);

    if (result->record_count > 1U) {
        qsort(result->records, result->record_count, sizeof(rbp_record_t), compare_records_by_source);
    }

    return st;
}
