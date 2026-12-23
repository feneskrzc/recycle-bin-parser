# recycle-bin-parser

[![CI](https://github.com/feneskrzc/recycle-bin-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/feneskrzc/recycle-bin-parser/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/feneskrzc/recycle-bin-parser)](https://github.com/feneskrzc/recycle-bin-parser/releases)
[![License: MIT](https://img.shields.io/github/license/feneskrzc/recycle-bin-parser)](LICENSE)

An independent, zero-dependency **C17** digital forensics CLI tool for directly parsing Windows Recycle Bin `$I` metadata artifacts (Version 1 & Version 2) on **Windows** and **Linux**.

Functionally inspired by Eric Zimmerman's [RBCmd](https://github.com/EricZimmerman/RBCmd), `recycle-bin-parser` is written from scratch without third-party Recycle Bin parsing libraries, focusing on memory safety, strict read-only evidence handling, Unicode correctness, and clean structured reporting (`table`, `json`, `csv`).

---

## Features

- **Direct Binary Parsing (C17, Zero Runtime Dependencies)**
  - **Version 1** (Windows Vista, 7, 8, 8.1) — fixed 544-byte structure, including slack-byte detection after NUL terminators.
  - **Version 2** (Windows 10, 11) — variable-length structure supporting long paths exceeding `MAX_PATH` (260 chars).
- **Extracted Forensic Fields**
  - Source artifact filename and path
  - `$I` format version & OS era label
  - Original full path and filename (UTF-16LE → UTF-8, supporting Turkish characters, Unicode BMP, and UTF-16 surrogate pairs)
  - Original file size (64-bit unsigned)
  - Deletion timestamp in UTC ISO 8601 (`YYYY-MM-DDTHH:MM:SS.fffffffZ`) with 100-nanosecond fidelity
  - Raw 64-bit Windows `FILETIME` (decimal and hex)
  - Inferred parent-directory Windows SID (contextual metadata only)
  - Matching `$R` content artifact existence (`found_file`, `found_directory`, `missing`, `not_applicable`)
  - Detailed per-record parse and anomaly warnings
- **Digital Forensics & Security Hardening**
  - Opens source artifacts strictly **read-only**; never modifies, deletes, or restores evidence.
  - Protects against buffer overflows, integer overflows, out-of-bounds reads, and oversized file exhaustion (1 MiB safety cap).
  - Handles truncated, corrupted, and unsupported artifacts gracefully without aborting directory scans.
  - Protects recursive traversal against symlink loops, NTFS reparse points/junctions, directory cycles, and excessive recursion depth.
  - RFC 4180 CSV escaping with **spreadsheet formula injection neutralization** (`=`, `+`, `-`, `@`, TAB, CR) and RFC 8259 JSON escaping.

> **Forensic Integrity Caveat**: Parent-directory SID extraction is inferred solely from directory naming structure and **must not** be presented as conclusive proof of user identity or who performed the deletion. Similarly, `$I` metadata is untrusted filesystem data that should be corroborated with `$MFT`, `$UsnJrnl`, Event Logs, and `$R` content analysis.

---

## Prebuilt Binaries

Download prebuilt **Windows x64** (`recycle-bin-parser-windows-x64.exe`), **Linux x64** (`recycle-bin-parser-linux-x64`), and `SHA256SUMS.txt` from the [GitHub Releases](https://github.com/feneskrzc/recycle-bin-parser/releases) page.

Verify binary integrity before use:

```bash
# Linux
sha256sum -c SHA256SUMS.txt

# Windows (PowerShell)
Get-FileHash .\recycle-bin-parser-windows-x64.exe -Algorithm SHA256
```

---

## Building from Source

### Prerequisites
- C17-compliant compiler (GCC, Clang, or MSVC)
- CMake ≥ 3.16

### Linux / macOS / MSYS2
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

### Windows (MSVC)
```powershell
cmake -S . -B build -DRBP_STATIC_RUNTIME=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

### Building with Sanitizers & Fuzzing (Linux)
```bash
# AddressSanitizer + UndefinedBehaviorSanitizer
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DRBP_ENABLE_ASAN=ON -DRBP_ENABLE_UBSAN=ON
cmake --build build-san
ctest --test-dir build-san --output-on-failure
./build-san/rbp_fuzz_standalone 50000

# Clang libFuzzer (automatically instruments parser sources with fuzzer + ASan + UBSan)
CC=clang cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Debug -DRBP_BUILD_FUZZER=ON
cmake --build build-fuzz
./build-fuzz/rbp_fuzz_parser -max_total_time=15
```

---

## CLI Usage

```bash
recycle-bin-parser --file sample.bin
recycle-bin-parser --directory ./artifacts
recycle-bin-parser --directory ./artifacts --recursive
recycle-bin-parser --directory ./artifacts --format json --output report.json
recycle-bin-parser --directory ./artifacts --format csv --output report.csv
recycle-bin-parser --help
recycle-bin-parser --version
```

### Options

| Option | Description |
| :--- | :--- |
| `-f, --file <path>` | Parse a single `$I` artifact file (any filename, read-only) |
| `-d, --directory <path>` | Scan a directory for `$I*` files (read-only) |
| `-r, --recursive` | Recursively traverse subdirectories while skipping symlinks & reparse points |
| `--include-all` | In directory mode, parse all regular files rather than filtering to `$I*` |
| `-F, --format <fmt>` | Output format: `table` (default), `json`, or `csv` |
| `-o, --output <path>` | Write report to file instead of stdout |
| `-h, --help` | Display usage information |
| `-v, --version` | Display tool version |

### Example Output (Synthetic Samples)

```bash
recycle-bin-parser --directory ./samples --recursive
```

```text
recycle-bin-parser v1.0.0 (Windows Recycle Bin $I Forensics Parser)
Note: Parsed $I metadata and parent-directory SID values are contextual filesystem artifacts, not verified proof of user identity or who executed the deletion.
Parsed records: 3 | Errors/Skipped: 0 | Skipped symlinks/reparse points: 0
================================================================================
[Record 1]
  Source Artifact     : $ISYN001.txt
  Source Path         : ./samples/S-1-5-21-0000000000-0000000000-0000000000-1001/$ISYN001.txt
  Format Version      : 1 (Version 1 (Windows Vista/7/8/8.1))
  Original Path       : C:\Users\SyntheticUser\Documents\quarterly_report_v1.txt
  Original Filename   : quarterly_report_v1.txt
  Original File Size  : 2048 bytes
  Deleted Time (UTC)  : 2025-03-14T15:09:26.1234567Z
  Raw FILETIME        : 133864385661234567 (0x01DB94F31369ED87)
  Parent Dir SID      : S-1-5-21-0000000000-0000000000-0000000000-1001
  Matching $R Found   : yes (found_file) -> ...\$RSYN001.txt
  Parse Warnings      : none
```

---

## Real-World Validation

The released `v1.0.0` Windows x64 executable was cross-validated read-only against real Windows 10/11 Recycle Bin artifacts using Eric Zimmerman's `RBCmd` as a reference tool:

- **Reference tool:** Eric Zimmerman `RBCmd 2026.11.0`
- **Real Windows Version 2 artifacts:** 4
- **Compared field discrepancies:** 0
- **Parsing errors:** 0
- **Evidence integrity verification:** 8/8 SHA-256 matches (pre/post across all 4 `$I` and 4 matching `$R` files)
- **JSON and CSV validation:** PASS
- **Real-world Unicode validation:** PASS for the tested character

> **Scope & Limitations**: The real-world validation sample is limited to **4 Version 2 records** from a single Windows host. **Version 1** (Vista/7/8/8.1) support is currently validated **only via synthetic fixtures**. These results verify field parity on the tested sample and do not claim superiority over `RBCmd` or 100% accuracy across all Windows Recycle Bin edge cases. No real user files, paths, SIDs, timestamps, or artifact hashes are stored in this repository.

---

## Documentation & Validation

- **Binary Format Specification & References**: [`docs/FORMAT_SPECIFICATION.md`](docs/FORMAT_SPECIFICATION.md)
- **Test Matrix, Sanitizer Coverage & Real-World Validation Methodology**: [`docs/VALIDATION.md`](docs/VALIDATION.md)
- **Synthetic Test Fixtures**: [`samples/README.md`](samples/README.md)
- **Changelog**: [`CHANGELOG.md`](CHANGELOG.md)

---

## Project Layout

```text
recycle-bin-parser/
├── CMakeLists.txt
├── include/rbp/          # Public C17 headers (parser, filetime, utf16, scanner, output)
├── src/                  # Pure C17 implementation & CLI entry point
├── tests/                # Automated unit & integration tests (CTest)
├── fuzz/                 # libFuzzer & standalone fuzzing harness
├── samples/              # 100% synthetic Version 1 & Version 2 binary fixtures
├── docs/                 # Format specification & validation documentation
└── .github/workflows/    # Cross-platform CI, sanitizers, Gitleaks, and Release pipelines
```

---

## Author & License

Developed by **Fehmi Enes Kirazci**.
Licensed under the [MIT License](LICENSE).
