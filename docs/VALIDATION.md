# Validation & Verification Report

This document summarizes how `recycle-bin-parser` is tested, verified, and what validation scope was executed for release `v1.0.0`.

## 1. Specification-Driven Synthetic Binary Validation

Independent byte-level test vectors were constructed directly from the `libyal/dtformats` specification and Microsoft `FILETIME` / UTF-16LE definitions (implemented in [`tests/test_main.c`](../tests/test_main.c) and [`samples/`](../samples/README.md)):

| Category | Scenarios Covered |
| :--- | :--- |
| **Version 1 (`$I` V1)** | Canonical 544-byte layout, non-zero post-NUL slack detection, truncated (< 544 B), trailing extra bytes (> 544 B) |
| **Version 2 (`$I` V2)** | Standard Win10/11 paths, extended paths (> 300 characters exceeding `MAX_PATH`), Turkish characters (`ÇçĞğİıÖöŞşÜü`), BMP symbols (`€`), UTF-16 surrogate pairs (`📄` `U+1F4C4`), missing NUL terminator, trailing payload bytes |
| **Timestamps (`FILETIME`)** | Unix epoch (`1970-01-01`), leap day (`2024-02-29T23:59:59.9999999Z`), modern timestamp with 100ns ticks (`2025-03-14T15:09:26.1234567Z`), `1601-01-01` lower bound, `9999-12-31` upper bound, invalid `0` and `UINT64_MAX` overflow guards |
| **Malformed / Adversarial** | Empty/truncated headers, unsupported format versions (`0`, `3`, `UINT64_MAX`), `path_length = 0`, `path_length = 0xFFFFFFFF` / `0x80000001` integer overflow traps, `path_length` exceeding file size, unpaired high/low surrogates, oversized file cap (> 1 MiB) |
| **Filesystem & Security** | Read-only opening, matching `$R` regular file & directory detection, missing `$R` warning, non-`$I` filename handling, parent-directory SID extraction, POSIX symlink cycle prevention, CSV formula injection neutralization (`=`, `+`, `-`, `@`, leading whitespace), JSON control-char escaping |

## 2. Compiler, Sanitizer & Fuzzing Matrix

Verified via automated CI (`.github/workflows/ci.yml`):
- **Compilers**: GCC (Ubuntu Linux), Clang (Ubuntu Linux & Windows), MSVC (Windows).
- **Strict warnings**: `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Werror` (GCC/Clang) and `/W4 /WX` (MSVC).
- **Memory & UB Sanitizers**: AddressSanitizer (`-fsanitize=address`) and UndefinedBehaviorSanitizer (`-fsanitize=undefined`) on Ubuntu Linux (GCC & Clang).
- **Fuzz Testing**:
  - `libFuzzer` target (`fuzz/fuzz_parser.c`) executed with ASan + UBSan under Clang.
  - Deterministic standalone fuzzer (`rbp_fuzz_standalone`) executing 50,000+ mutated binary inputs.
- **Secret Scanning**: Gitleaks scan on repository history.

## 3. Cross-Tool Validation Status Against Eric Zimmerman's RBCmd

> **Honest Disclosure**: Live side-by-side comparison against **Eric Zimmerman's `RBCmd`** using real-world Windows `$I` artifacts was **not performed** during automated development because neither `RBCmd` nor shareable, anonymized real-world Windows Recycle Bin artifacts were present in the build environment. Furthermore, personal host Recycle Bin files and real user SIDs were intentionally excluded to preserve privacy and prevent leaking personal data.

### How to Perform Side-by-Side Comparison with `RBCmd`

Analysts who have a disposable Windows test VM and `RBCmd.exe` can cross-validate outputs directly:

```powershell
# 1. Create and delete test files inside an isolated Windows VM, then copy C:\$Recycle.Bin\<SID> to C:\test_artifacts
# 2. Run Eric Zimmerman's RBCmd:
RBCmd.exe -d "C:\test_artifacts" --csv "C:\compare_out" --csvf "rbcmd.csv"

# 3. Run recycle-bin-parser:
recycle-bin-parser.exe --directory "C:\test_artifacts" --recursive --format csv --output "C:\compare_out\rbp.csv"

# 4. Compare SourceName, FileSize, FileName (original_path), and DeletedOn (UTC) across both CSVs.
```
