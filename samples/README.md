# Synthetic Sample Artifacts

All files in this directory are **100% synthetic test fixtures** crafted directly from the `libyal/dtformats` Windows Recycle Bin `$I` binary specification. No real user files, real Windows SIDs, or personal system artifacts are included.

## Included Files

| File | Format | Original Path | Original Size | Deleted Time (UTC) | Matching `$R` |
| :--- | :--- | :--- | ---: | :--- | :--- |
| `sample.bin` | Version 2 | `C:\Users\AdliBilişim\Belgeler\Çalışma_İstanbul_ğüşöç_📄.pdf` | `524288` | `2024-02-29T23:59:59.9999999Z` | Not applicable |
| `S-1-5-21-0000000000-0000000000-0000000000-1001/$ISYN001.txt` | Version 1 (544 B) | `C:\Users\SyntheticUser\Documents\quarterly_report_v1.txt` | `2048` | `2025-03-14T15:09:26.1234567Z` | Yes (`$RSYN001.txt`) |
| `S-1-5-21-0000000000-0000000000-0000000000-1001/$ISYN002.pdf` | Version 2 | `C:\Users\AdliBilişim\Belgeler\Çalışma_İstanbul_ğüşöç_📄.pdf` | `524288` | `2024-02-29T23:59:59.9999999Z` | Yes (`$RSYN002.pdf`) |
| `S-1-5-21-0000000000-0000000000-0000000000-1001/$ISYN003.bin` | Version 2 (>260 chars) | `C:\Users\SyntheticLab\nested_forensic_directory\...\archived_evidence_log.bin` | `10485760` | `2025-03-14T15:09:26.0000000Z` | No (missing `$R`) |

> **Note**: `S-1-5-21-0000000000-0000000000-0000000000-1001` is a synthetic placeholder SID used solely to demonstrate parent-directory SID inference.
