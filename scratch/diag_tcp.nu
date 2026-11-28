let files = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"

def ld [p: string] {
  let b = (polars open $p -t ndjson --infer-schema 5000
    | try { polars get event | polars unnest event | polars filter ((polars col Protocol) == "TCP") })
  let cols: list<string> = ($b | polars columns)
  let b2 = (if ("CommandRaw" in $cols) { $b } else { $b | polars with-column [(polars lit "" | polars as CommandRaw)] })
  $b2 | polars select [ID Msg Handler Description SourceIp DateTime Command CommandRaw CommandOutput Status]
}

let df = ($files | each { ld $in }
  | reduce {|it, acc| $it | polars concat $acc }
  | polars unique --subset [ID Msg Handler DateTime]
  | polars collect)

print "=== Msg x presence Description / SourceIp ==="
print ($df
  | polars with-column [
      ((polars col Description) | polars is-not-null | polars as hasDesc)
      ((polars col SourceIp) | polars is-not-null | polars as hasIp)
    ]
  | polars group-by [Msg hasDesc hasIp]
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars sort-by -r [true] n
  | polars into-nu)

print "\n=== New TCP attempt: top Descriptions ==="
print ($df | polars filter ((polars col Msg) == "New TCP attempt")
  | polars get Description | polars value-counts
  | polars sort-by -r [true] count | polars into-nu | first 15)

print "\n=== End TCP Session: exemples bruts ==="
print ($df | polars filter ((polars col Msg) == "End TCP Session")
  | polars select [ID SourceIp Description Handler Command CommandRaw]
  | polars first 4 | polars into-nu)

print "\n=== New TCP attempt: exemples bruts ==="
print ($df | polars filter ((polars col Msg) == "New TCP attempt")
  | polars select [ID SourceIp Description Handler Command CommandRaw]
  | polars first 4 | polars into-nu)

print "\n=== Un ID de session complete (3 evenements) ==="
let sid = ($df | polars filter ((polars col Msg) == "End TCP Session") | polars get ID | polars into-nu | first)
print $"id=($sid)"
print ($df | polars filter ((polars col ID) == $sid) | polars into-nu)
