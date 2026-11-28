---
name: analyze-beelzebub
description: Workflow for analyzing Beelzebub honeypot JSON logs using Nushell + Polars
source: auto-skill
extracted_at: '2026-06-20T14:18:44.786Z'
---

## Overview

This project uses **Nushell** with the **Polars** plugin to analyze Beelzebub honeypot logs stored as gzipped NDJSON files in `./log/beelzebub.json.*.gz`.

## Prerequisites

- Nushell with `polars` plugin activated (`plugin use polars`)
- [Xan](https://github.com/medialab/xan) for terminal-based graphing
- Beelzebub JSON logs in `./log/` as `.gz` files

## Core workflow

### 1. Load and parse logs

```nushell
source main-beel.nu
```

This creates the following variables:

| Variable | Type | Description |
|----------|------|-------------|
| `$dfssh` | polars_dataframe | SSH events (User, Password, DateTime, RemoteAddr, Command, SourceIp) |
| `$dfhttp` | polars_dataframe | HTTP events (DateTime, RemoteAddr, SourceIp, Headers, UserAgent, Body, RequestURI, etc.) |
| `$download_commands` | polars_dataframe | Unique wget/ftp/curl commands |
| `$others_commands` | polars_dataframe | Unique python/env/export commands |
| `$urls` | table | URL download frequencies (Command, count) |
| `$decoded` | list<string> | Base64-decoded commands |

### 2. Explore data

```nushell
# Interactive table viewer
$dfssh | polars into-nu | explore
$dfhttp | polars into-nu | explore

# Quick peek
$dfssh | polars into-nu | first 5
$dfhttp | polars into-nu | first 5
```

### 3. Analyze SSH commands

```nushell
# Top 50 most used commands
$dfssh
    | polars get Command
    | polars filter ((polars col Command) != '')
    | polars rename Command value
    | polars value-counts
    | polars into-nu
    | str trim --char "'"
    | sort-by -r count
    | first 50
    | to csv
    | xan hist -R

# Keyword frequency (split into words, filter length > 3)
$dfssh
    | polars get Command
    | polars select (polars col Command | polars str-split " " | polars explode)
    | polars rename Command value
    | polars filter ((polars col value) != '')
    | polars filter ((polars col value | polars str-lengths) > 3)
    | polars value-counts
    | polars into-nu
    | str trim --char "'"
    | sort-by -r count
    | first 50
    | to csv
    | xan hist -R
```

### 4. Analyze HTTP events

```nushell
# Docker API endpoint scanning
$dfhttp | polars into-nu | get RequestURI | split column "path=" | get column0 | uniq -c | sort-by -r count | first 15

# Docker exec/create attempts
$dfhttp | polars into-nu | get RequestURI | split column "path=" | get column0 | uniq -c | sort-by -r count | where value =~ "create|exec"
```

### 5. Download URLs analysis

```nushell
# View URL frequencies (already computed in $urls)
$urls

# Save decoded commands
$decoded | tee {save -f ./json/decoded.json}
```

## Nushell + Polars gotchas

- **Never cap output inside a live pipeline.** Use `| complete` to capture full result, then slice via `$history.<index>`.
- **Polars DataFrames** must be converted with `polars into-nu` before using standard nushell commands (`sort-by`, `first`, `to csv`, etc.).
- **`polars collect`** is needed after `polars into-nu` when chaining polars operations.
- **`polars shape`** returns a custom type — not NUON-compatible. Use `polars into-nu` instead.
- **`where` with regex:** use `=~` with a bare string, NOT `-i` flag (case-insensitive is not supported on `=~`).
- **`items` requires a closure:** `$env | items {|e| ...}` not `$env | items`.
- **`sort-by` requires a comparator:** use `sort` instead of `sort-by` when no comparator needed.

## File structure

```
./log/beelzebub.json.*.gz   # Raw honeypot logs (gzipped NDJSON)
./json/                     # Processed outputs
./slow/                     # Legacy scripts (no Polars — deprecated)
main-beel.nu                # Main analysis script
decode_b64.nu               # Base64 decoding helper
```
