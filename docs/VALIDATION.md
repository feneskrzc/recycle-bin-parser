# Validation & Verification Report

This document summarizes how `recycle-bin-parser` is tested and verified across synthetic test vectors, static/dynamic security checks, and a limited real-world cross-tool validation against Eric Zimmerman's `RBCmd`.

---

## 1. Specification-Driven Synthetic Binary Validation

Independent byte-level test vectors were constructed directly from the `libyal/dtformats` specification and Microsoft `FILETIME` / UTF-16LE definitions (implemented in [`tests/test_main.c`](../tests/test_main.c) and [`samples/`](../samples/README.md)):

| Category | Scenarios Covered |
| :--- | :--- |
| **Version 1 (`$I` V1)** | Canonical 544-byte layout, non-zero post-NUL slack detection, truncated (< 544 B) including odd trailing byte, trailing extra bytes (> 544 B) |
| **Version 2 (`$I` V2)** | Standard Win10/11 paths, extended paths (> 300 characters exceeding `MAX_PATH`), Turkish characters (`ÇçĞğİıÖöŞşÜü`), BMP symbols (`€`), UTF-16 surrogate pairs (`📄` `U+1F4C4`), missing NUL terminator, trailing payload bytes, embedded-NUL hidden payload detection |
| **Timestamps (`FILETIME`)** | Unix epoch (`1970-01-01`), leap day (`2024-02-29T23:59:59.9999999Z`), modern timestamp with 100ns ticks (`2025-03-14T15:09:26.1234567Z`), `1601-01-01` lower bound, `9999-12-31` upper bound, invalid `0` and `UINT64_MAX` overflow guards, plausible-era warnings (`< 2006`, `>= 2100`) |
| **Malformed / Adversarial** | Empty/truncated headers, unsupported format versions (`0`, `3`, `UINT64_MAX`), `path_length = 0`, `path_length = 0xFFFFFFFF` / `0x80000001` integer overflow traps, `path_length` exceeding file size, unpaired high/low surrogates, oversized file cap (> 1 MiB) |
| **Filesystem & Security** | Read-only opening, matching `$R` regular file & directory detection, missing `$R` warning, non-`$I` filename handling, `[MS-DTYP]` parent-directory SID validation, POSIX symlink & Windows reparse point loop prevention, CSV formula injection neutralization (`=`, `+`, `-`, `@`, leading whitespace, BOM), RFC 8259 JSON UTF-8 sanitization, terminal ANSI/C1 escape sanitization |

---

## 2. Compiler, Sanitizer & Fuzzing Matrix

Verified via automated CI (`.github/workflows/ci.yml`):
- **Compilers**: GCC (Ubuntu Linux), Clang (Ubuntu Linux & Windows), MSVC (Windows).
- **Strict warnings**: `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Werror` (GCC/Clang) and `/W4 /WX` (MSVC).
- **Memory & UB Sanitizers**: AddressSanitizer (`-fsanitize=address`) and UndefinedBehaviorSanitizer (`-fsanitize=undefined`) on Ubuntu Linux (GCC & Clang).
- **Fuzz Testing**:
  - `libFuzzer` target (`fuzz/fuzz_parser.c` compiled directly with `src/parser.c`, `src/filetime.c`, `src/utf16.c`) executed with ASan + UBSan under Clang.
  - Deterministic standalone fuzzer (`rbp_fuzz_standalone`) executing 50,000+ mutated binary inputs.
- **Secret Scanning**: Checksum-verified Gitleaks scan across full repository history.

---

## 3. Real-World Cross-Tool Validation (vs. Eric Zimmerman's RBCmd)

### Summary Results

| Metric | Result |
| :--- | :--- |
| **Tested Binary** | `recycle-bin-parser-windows-x64.exe` (GitHub Release `v1.0.0`, SHA-256 verified against `SHA256SUMS.txt`) |
| **Reference Tool** | Eric Zimmerman `RBCmd 2026.11.0` (official release) |
| **Real Windows Version 2 Artifacts** | 4 (`$I` files with 4 corresponding `$R` files) |
| **Compared Field Discrepancies** | 0 |
| **Parsing Errors / Warnings** | 0 |
| **Evidence Integrity Verification** | 8/8 SHA-256 matches (pre-run vs. post-run across all 4 `$I` and 4 `$R` files) |
| **JSON & CSV Validation** | PASS (strict UTF-8 `json.load` and `csv.DictReader` validation) |
| **Real-World Unicode Validation** | PASS for the tested non-ASCII character |

### Methodology

1. **Scope Isolation & Read-Only Handling**
   - Only 4 newly created test `$I`/`$R` artifact pairs in a live Windows `$Recycle.Bin` directory were targeted. Existing unrelated user artifacts were excluded from inspection, and filesystem security permissions were left untouched.
   - Both `recycle-bin-parser-windows-x64.exe` and `RBCmd.exe` were executed strictly read-only against the 4 target `$I` artifacts without modifying, deleting, or restoring any Recycle Bin entry.

2. **Pre-Run and Post-Run Evidence Integrity**
   - Cryptographic SHA-256 digests and exact byte sizes were recorded for all 8 live target files (`4 $I` metadata files and `4 $R` data files) prior to running either parser.
   - After both tools completed execution, SHA-256 digests and byte sizes were recomputed and compared programmatically: all **8/8 hashes matched identically**.

3. **Field-by-Field Cross-Tool Comparison**
   - `RBCmd` was invoked with `--dt "yyyy-MM-ddTHH:mm:ss.fffffffZ"` so UTC timestamps could be compared at full 100-nanosecond `FILETIME` resolution.
   - For each of the 4 artifacts, the following fields were compared programmatically across `recycle-bin-parser` JSON/CSV outputs, `RBCmd` CSV/console outputs, raw binary headers, and on-disk `$R` file sizes:
     - **Original full path & filename**: 4/4 exact codepoint match (including 1 artifact containing a non-ASCII Turkish character).
     - **Original file size**: 4/4 exact match across `recycle-bin-parser`, `RBCmd`, and actual on-disk `$R` file size.
     - **Deletion timestamp (UTC)**: 4/4 exact match to 7 fractional digits (`100ns` ticks).
     - **Format version**: 4/4 identified as Version 2 (Windows 10/11) by both tools.
     - **Matching `$R` detection**: `recycle-bin-parser` verified all 4 sibling `$R` files as `found_file` (note: `RBCmd` CSV output does not include a sibling `$R` existence column).
   - **Observed Output Schema Differences (Non-Error):** `RBCmd` prints Version 2 in console output while recording a generic `$I` label in its CSV `FileType` column, whereas `recycle-bin-parser` exports numeric `format_version`, raw `FILETIME` (decimal and hex), contextual parent-directory SID, and sibling `$R` status in structured outputs.

4. **JSON and CSV Output Validation**
   - Both single-file (`--file`) and recursive directory (`--directory --recursive`) JSON and CSV reports generated from the 4 real artifacts were parsed with Python's `json.load()` and `csv.DictReader` in strict UTF-8 mode, verifying valid syntax, expected column counts, UTF-8 encoding fidelity, and presence of forensic disclaimer metadata.

### Explicit Limitations & Privacy Policy

- **Small Real-World Sample**: The real-world cross-validation is limited to **4 Version 2 records** from a single Windows system. It confirms exact field agreement on that sample and does **not** claim superiority over `RBCmd` or guarantee 100% accuracy across every Windows build or edge case.
- **Version 1 Coverage**: Real-world Windows Vista/7/8/8.1 Version 1 `$I` artifacts were not present on the test machine; therefore, **Version 1 support is currently validated exclusively through specification-derived synthetic binary fixtures**.
- **Real-World Unicode Coverage**: Only one non-ASCII Turkish character appeared in the 4 real-world artifacts; broader Turkish characters, multi-script BMP characters, and 4-byte UTF-16 surrogate pairs remain validated via synthetic fixtures.
- **Privacy**: No personal filenames, file paths, user SIDs, real deletion timestamps, artifact hashes, or raw real analysis outputs are published in this repository.

---

## 4. Reproducing Side-by-Side Comparison with `RBCmd`

Analysts who wish to perform independent cross-validation on their own disposable Windows test VM can run:

```powershell
# 1. Create and delete test files inside an isolated Windows VM, then copy target $I/$R pairs to C:\test_artifacts
# 2. Run Eric Zimmerman's RBCmd:
RBCmd.exe -d "C:\test_artifacts" --dt "yyyy-MM-ddTHH:mm:ss.fffffffZ" --csv "C:\compare_out" --csvf "rbcmd.csv"

# 3. Run recycle-bin-parser:
recycle-bin-parser-windows-x64.exe --directory "C:\test_artifacts" --recursive --format csv --output "C:\compare_out\rbp.csv"

# 4. Compare SourceName, FileSize, FileName (original_path), and DeletedOn (UTC) across both CSVs.
```
