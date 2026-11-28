---
name: nushell-to-python-polars
description: Convert Nushell honeypot analysis scripts to Python with Polars while preserving all detection logic
source: auto-skill
extracted_at: '2026-07-16T11:40:38.327Z'
---

## Overview

When converting a Nushell honeypot analysis script (e.g. `main-beelzebub-ai-enhanced.nu`) to Python with Polars, follow this structured approach to maintain fidelity across all detection sections.

## Procedure

### 1. Understand the Nushell pipeline structure

The source script typically has these sections:
- Log loading (`.gz` NDJSON files)
- SSH/HTTP extraction with `polars get event | polars unnest event`
- Command filtering by regex patterns (download, persistence, recon, etc.)
- Value-counts and aggregation
- String operations (base64 decode, URL extraction)
- Score computation across multiple rules
- JSON export

### 2. JSON parsing with nested struct fields

Beelzebub logs have a nested structure: `{ "event": { "Protocol": "...", ... }, "level": "info", ... }`. In Nushell this is handled with `polars get event | polars unnest event`. In Python Polars:

```python
def unnest_event(df: pl.DataFrame) -> pl.DataFrame:
    """Unnest the 'event' struct column so all sub-fields become top-level."""
    if "event" not in df.columns:
        return df
    return df.unnest("event")
```

### 3. Map Nushell patterns to Python equivalents

| Nushell | Python/Polars |
|---------|---------------|
| `ls log/*.gz \| each { polars open $in }` | `glob.glob` + `gzip.open` loop |
| `polars get event \| polars unnest event` | `df.unnest("event")` |
| `polars filter (col X \| contains pattern)` | `df.filter(pl.col("X").str.contains(pattern))` |
| `polars str-split " " \| explode` | `df.with_columns(col.str.split(" ")).explode("words")` (no unnest needed) |
| `polars value-counts \| polars into-nu` | `df.get_column("X").value_counts()` (returns DataFrame) |
| `polars sort-by -r count` | `.sort("count", descending=True)` |
| `polars group-by X \| polars agg [...]` | `df.group_by("X").agg([...])` |
| `$password \| hash md5` | `hashlib.md5(pwd.encode()).hexdigest()` |
| `decode base64` | `base64.b64decode(padded).decode("iso-8859-1")` |
| `polars select ... \| polars into-nu` | `df.to_dicts()` |

### 4. Key pitfalls

- **`unnest` only works on struct columns.** After `explode("words")`, the column is a string — do NOT call `.unnest("words")` after. Just `.rename({"words": "word"})` is sufficient.
- **`sort_by` vs `sort`:** Polars `sort_by` may not be available on all DataFrame types depending on version. Use `.sort("column", descending=True)` as the reliable fallback.
- **`value_counts()` returns a DataFrame**, not a Series. Chain `.sort()` directly on it.
- **Regex for command patterns:** Use word boundaries `\b...\b` for precise matching, similar to Nushell's `contains` with improved patterns.
- **Empty DataFrame handling:** Always check `df.is_empty()` before operations that assume non-empty DataFrames.
- **`pl.concat` schema mismatch:** Beelzebub .gz files may have different struct field counts in the `event` column, causing `pl.concat(dfs)` to fail with `SchemaError: structs have different number of fields`. **Fix:** filter and unnest each file individually before collecting into separate lists (e.g. `ssh_parts`, `http_parts`), then `pl.concat` only within each homogeneous list.
- **`value_counts` missing on DataFrame:** Modern Polars versions removed `DataFrame.value_counts()`. **Fix:** replace every `.value_counts("col")` with `.group_by("col").agg(pl.len().alias("count"))`. This applies to all places where the Nushell equivalent was `polars value-counts`.

### 5. Output structure

Match the Nushell script's export sections:
- `json/decoded.json` — decoded base64 payloads
- `json/soc_export.json` — structured SOC report with:
  - Summary counts (SSH/HTTP events, confirmed compromised, multi-channel, etc.)
  - Top attackers by score
  - DNS anomalies
  - HTTP payloads
  - Crypto mining attempts
  - Evidence tampering
  - First-seen timestamps per IP
  - Password intelligence (with MD5 hashes)
  - HTTP-only attackers

### 6. CLI interface

Use `argparse` for configurable paths:
```python
parser.add_argument("--logdir", default="log")
parser.add_argument("--jsondir", default="json")
```

### 7. Progress reporting

Print progress for each `.gz` file being loaded and output a final summary with counts per detection category, matching the Nushell script's print layout.