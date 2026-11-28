# MongoDB/TCP aggregation across all gz files
let files = (ls log/beelzebub.json.*.gz | get name)
let df = $files
  | each {|f| polars open $f -t ndjson --infer-schema 5000
      | try { polars get event | polars unnest event
              | polars filter ((polars col Protocol) == "TCP")
              | polars select [SourceIp Description DateTime] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect

let rows = ($df | polars into-nu)
let n = ($rows | length)
let u = ($rows | get SourceIp | uniq | length)
let mn = ($rows | get DateTime | sort | first)
let mx = ($rows | get DateTime | sort | last)

print $"TOTAL_TCP_EVENTS_GZ ($n)"
print $"UNIQUE_MONGO_IPS ($u)"
print $"MIN_DATE ($mn)"
print $"MAX_DATE ($mx)"
print $"DESC_DIST {($rows | get Description | uniq --count | to json)}"
print "TOP15_MONGO_IPS"
print ($rows | get SourceIp | uniq --count | sort-by -r count | first 15 | to json)
