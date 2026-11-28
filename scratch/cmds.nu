# Full command categorization across all SSH sessions
let files = (ls log/beelzebub.json.*.gz | get name)
let dfssh = $files
  | each {|f| polars open $f -t ndjson --infer-schema 5000
      | try { polars get event | polars unnest event
              | polars filter ((polars col Protocol) == "SSH")
              | polars select [User Password DateTime RemoteAddr Protocol Command SourceIp] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect

let rows = ($dfssh | polars into-nu)
print $"SSH_TOTAL ($rows | length)"

# Unique commands + count (non-empty), top 60
let freq = ($rows | get Command | where {|c| ($c | str trim | str length) > 0 } | uniq --count | sort-by -r count)
print $"UNIQUE_NONEMPTY_COMMANDS ($freq | length)"
print "TOP_60_COMMANDS"
print ($freq | first 60 | to json)
