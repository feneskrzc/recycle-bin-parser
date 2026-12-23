# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-24

### Added
- Original C17 direct binary parser for Windows Recycle Bin `$I` metadata artifacts:
  - **Version 1** (Windows Vista, 7, 8, 8.1) fixed 544-byte structure.
  - **Version 2** (Windows 10, 11) variable-length structure supporting extended paths beyond 260 characters.
- Cross-platform CLI supporting `--file`, `--directory`, `--recursive`, `--include-all`, `--format (table|json|csv)`, `--output`, `--help`, and `--version`.
- Pure C17 Windows `FILETIME` to UTC ISO 8601 (`YYYY-MM-DDTHH:MM:SS.fffffffZ`) converter with overflow and invalid-range detection.
- Pure C17 UTF-16LE to UTF-8 decoder with full Turkish/Unicode support, UTF-16 surrogate pair decoding, and malformed surrogate replacement (`U+FFFD`) with parse warnings.
- Contextual parent-directory SID extraction with explicit forensic disclaimers.
- Read-only matching `$R` artifact detection (`found_file`, `found_directory`, `missing`, `not_applicable`).
- Symlink, NTFS reparse point, directory cycle, and recursion depth protection during recursive scans.
- RFC 4180 CSV escaping with spreadsheet formula injection neutralization (`=`, `+`, `-`, `@`, TAB, CR) and RFC 8259 JSON escaping.
- Automated unit/integration test suite, libFuzzer / standalone fuzzing harness, synthetic sample fixtures, and binary format documentation.
- GitHub Actions CI (Ubuntu GCC/Clang, Windows MSVC/Clang, ASan/UBSan, fuzzing, Gitleaks) and automated Release workflow publishing Windows x64 and Linux x64 binaries with `SHA256SUMS.txt`.
