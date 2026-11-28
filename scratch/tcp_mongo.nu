# Analyze TCP/MongoDB events in the ACTIVE (non-gz) log
let d = (open --raw log/beelzebub.json | lines
    | where {|l| ($l | str contains '"Protocol"') }
    | each {|l| $l | from json | get event })

let tcp = ($d | where {|r| $r.Protocol == "TCP" })
print $"TCP events in active log: ($tcp | length)"
print $"  Descriptions: (($tcp | get Description | uniq) | to json)"
print $"  Top sources: (($tcp | get SourceIp | uniq --count | sort-by -r count | first 10) | to json)"

let b0 = ($tcp | first 1 | get Body)
print $"  Sample Body len=($b0 | str length)"
print $"  Sample Body head: ($b0 | str substring 0..100)"
$tcp | first 1 | each {|r|
    print $"  Desc=($r.Description)  RemoteAddr=($r.RemoteAddr)  SourcePort=($r.SourcePort)"
}

# Now aggregate TCP across ALL files (gz + active) via polars, to get total + per-IP + ports
print "\n=== TCP/MongoDB across ALL 31 files ==="
let files = (ls log/beelzebub.json.*.gz | get name)
let df = $files
  | each {|f| polars open $f -t ndjson --infer-schema 5000
      | try { polars get event | polars unnest event
              | polars filter ((polars col Protocol) == 'TCP')
              | polars select [SourceIp DateTime Description HostHTTPRequest Body] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect

print $"  TOTAL TCP events (gz only): ($df | polars into-nu | length)"
print $"  Top TCP sources (all files):"
print ($df | polars into-nu | get SourceIp | uniq --count | sort-by -r count | first 15)
print $"  Unique TCP source IPs: ($df | polars into-nu | get SourceIp | uniq | length)"
