# Windows Recycle Bin `$I` Binary Format Specification

This document describes the on-disk binary structure of Windows Recycle Bin `$I` metadata files parsed by `recycle-bin-parser`, verified against the `libyal/dtformats` specification and Microsoft Windows data type documentation.

## Overview

Starting with Windows Vista, items moved to the Recycle Bin are stored under:

```text
<Volume>:\$Recycle.Bin\<User-SID>\
```

For each deleted file or folder, Windows creates two paired entries sharing a 6-character identifier (and original file extension, where applicable):

- **`$I<id>[.ext]`**: Metadata file recording format version, original file size, deletion timestamp, and original full path.
- **`$R<id>[.ext]`**: Deleted content file or directory containing the actual data.

`recycle-bin-parser` parses `$I` files strictly **read-only** and inspects whether a sibling `$R` entry exists without opening, modifying, or restoring the `$R` payload.

---

## Common Header (Offsets `0x00` – `0x17`)

All multi-byte integer fields are stored in **little-endian** byte order.

| Offset | Size (Bytes) | Type | Field | Description |
| :--- | :---: | :--- | :--- | :--- |
| `0x00` | 8 | `uint64_t` (LE) | Format Version | `1` for Vista/7/8/8.1; `2` for Windows 10/11 |
| `0x08` | 8 | `uint64_t` (LE) | Original File Size | Size in bytes of the deleted item prior to deletion |
| `0x10` | 8 | `uint64_t` (LE) | Deletion Time | 64-bit Windows `FILETIME` (UTC) |

---

## Format Version 1 (Windows Vista, 7, 8, 8.1)

Canonical total size: **544 bytes** (`0x220`).

| Offset | Size (Bytes) | Type | Field | Description |
| :--- | :---: | :--- | :--- | :--- |
| `0x00` | 24 | Common Header | Header | Version = `0x0000000000000001` |
| `0x18` | 520 | UTF-16LE | Original Path | Fixed 260-code-unit buffer (`MAX_PATH`), NUL-terminated and NUL-padded |

### Forensic Edge Cases Handled (Version 1)
- **Truncated file (`24 <= size < 544`)**: Decodes available UTF-16LE pairs safely and emits a truncation warning.
- **Trailing bytes (`size > 544`)**: Parses only the canonical 520-byte path field and emits a trailing-data warning.
- **Slack bytes after NUL**: Real Windows Version 1 files can retain non-zero uninitialized buffer slack after the first `0x0000` terminator. The parser halts string decoding at the first NUL and emits an informational warning if non-zero bytes exist afterward.

---

## Format Version 2 (Windows 10, 11)

Variable total size: **`28 + (path_length * 2)` bytes**.

| Offset | Size (Bytes) | Type | Field | Description |
| :--- | :---: | :--- | :--- | :--- |
| `0x00` | 24 | Common Header | Header | Version = `0x0000000000000002` |
| `0x18` | 4 | `uint32_t` (LE) | Path Length | Number of UTF-16LE code units in the path string (typically includes trailing `0x0000`) |
| `0x1C` | `path_length * 2` | UTF-16LE | Original Path | Variable-length path supporting extended paths (> 260 characters), NUL-terminated |

### Safety & Validation Rules (Version 2)
- Rejects files smaller than 28 bytes (`RBP_ERR_TRUNCATED`).
- Rejects `path_length == 0`, `path_length > 65536`, or `path_length > (file_size - 28) / 2` using overflow-safe arithmetic (`RBP_ERR_INVALID_PATH_LENGTH`).
- Stops decoding at the first UTF-16LE `0x0000` terminator or at `path_length` code units, emitting a warning if no NUL terminator was present or if extra trailing bytes follow the declared path payload.

---

## Data Types & Decoding Details

### Windows `FILETIME`
- Defined as the number of 100-nanosecond intervals since **1601-01-01T00:00:00Z** (UTC).
- Converted directly to ISO 8601 UTC (`YYYY-MM-DDTHH:MM:SS.fffffffZ`) using overflow-free Gregorian calendar arithmetic rather than platform `time_t`.
- `0` and values exceeding `9999-12-31T23:59:59.9999999Z` (`2650467743999999999`) are flagged as invalid timestamps while preserving the raw 64-bit value.
- Plausible-era warnings are emitted for valid timestamps predating 2006 (Windows Vista release era) or at/after year 2100.

### UTF-16LE to UTF-8 Conversion
- Decodes Basic Multilingual Plane code points (including Turkish characters `ÇçĞğİıÖöŞşÜü`) and valid UTF-16 surrogate pairs (`U+10000` – `U+10FFFF`) into RFC 3629 UTF-8.
- Unpaired high or low surrogates are replaced with `U+FFFD` (`0xEF 0xBF 0xBD`) and recorded in `warnings`.

### Forensic Interpretation Caveats
1. **Parent-Directory SID**: A SID directory name (e.g., `S-1-5-21-...`) is contextual filesystem structure. It does **not** constitute standalone proof of which account performed the deletion (for example, an administrator or another process may have accessed, copied, or altered the Recycle Bin folder).
2. **Untrusted Metadata**: `$I` files can be modified, fabricated, or timestamp-manipulated. Always corroborate Recycle Bin findings with NTFS `$MFT`, `$UsnJrnl`, `$LogFile`, Event Logs, and `$R` content analysis.

---

## References

1. Joachim Metz (`libyal/dtformats`), *Windows Recycle.Bin file formats*: https://github.com/libyal/dtformats/blob/main/documentation/Windows%20Recycle.Bin%20file%20formats.asciidoc
2. Microsoft Learn, *FILETIME structure (`minwinbase.h`)*: https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-filetime
3. Microsoft Learn, *Security Identifiers (SIDs)*: https://learn.microsoft.com/en-us/windows/win32/secauthz/security-identifiers
4. Eric Zimmerman, *RBCmd* (functional inspiration for CLI forensics workflow): https://github.com/EricZimmerman/RBCmd
5. Unicode Consortium, *The Unicode Standard — UTF-16 & UTF-8 Encoding Forms* (RFC 3629)
