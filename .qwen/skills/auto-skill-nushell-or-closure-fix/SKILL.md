---
name: auto-skill-nushell-or-closure-fix
description: Fix Nushell "incomplete math expression" error when chaining `or` across multiple lines inside a closure
source: auto-skill
extracted_at: '2026-07-15T10:41:21.274Z'
---

# Fix Nushell `or` inside closure — incomplete math expression

## Problem
When chaining multiple `str contains -i ...` expressions with `or` inside a `where { |e| ... }` closure, Nushell throws:

```
Error: nu::parser::incomplete_math_expression
  × Incomplete math expression.
    ╭─[file.nu:LINE:COL]
 LINE │ ($url | str contains -i "docker") or
      ·                                       ─┬
      ·                                        ╰── incomplete math expression
```

This happens because Nushell's parser cannot handle line breaks between `or`-chained expressions inside a closure body.

## Root cause
The Nushell parser treats the `or` at the end of a line inside a closure as an incomplete binary operation — it expects the right-hand side immediately on the same line, not on the next line.

## Approach tried (and why it failed)

1. **`str match` with regex pattern** — ❌ `str match` is not a native Nushell command. The available commands are under `str` but there's no `match` subcommand.
2. **`str downcase` / `str lowercase` + `str match`** — ❌ `str downcase` is deprecated (→ `str lowercase`), and `str match` still doesn't exist.
3. **Escaped regex `\.` in string literal** — ❌ Nushell strings don't accept `\.` as an escape sequence. Use `[.]` instead if you need regex character classes.

## Working solution
Put **all `or`-chained expressions on a single line**:

```nushell
let docker_events = $soc_export.events | where { |e|
    let url = ($e | get "request.url" | default "")
    let ua = ($e | get "user_agent" | default "")
    ($url | str contains -i "docker") or ($url | str contains -i "containers/") or ($url | str contains -i "images/") or ($url | str contains -i "volumes/") or ($url | str contains -i "exec/") or ($url | str contains -i "v1.") or ($url | str contains -i "/start") or ($url | str contains -i "/stop") or ($url | str contains -i "/restart") or ($ua | str contains -i "docker-client")
}
```

## Related notes
- `str contains -i` → case-insensitive substring match (no regex)
- `math round` uses `-p` (precision), not `-d` (digits): `math round -p 2`
- `str lowercase` is the current replacement for the deprecated `str downcase`