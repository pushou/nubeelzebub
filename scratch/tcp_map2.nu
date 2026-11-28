let files = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"

let lf = ($files | each {|f|
  let b = (polars open $f -t ndjson --infer-schema 5000
    | try { polars get event | polars unnest event | polars filter ((polars col Protocol) == "TCP") })
  let cols: list<string> = ($b | polars columns)
  let b2 = (if ("SourcePort" in $cols) { $b } else { $b | polars with-column [(polars lit "" | polars as SourcePort)] })
  $b2 | polars select [Description SourcePort Msg]
} | reduce {|it, acc| $it | polars concat $acc })

let df = ($lf | polars collect)
print "== Description x SourcePort =="
print ($df | polars filter ((polars col Description) != "")
  | polars group-by [Description SourcePort]
  | polars agg [(polars col Msg | polars count | polars as n)]
  | polars sort-by -r [true] n | polars into-nu | transpose -rd | to tsv | print)
print "\n== SourcePort distincts (tous Msg) =="
print ($df | polars group-by SourcePort | polars agg [(polars col Msg | polars count | polars as n)]
  | polars sort-by -r [true] n | polars into-nu | transpose -rd | to tsv | print)
