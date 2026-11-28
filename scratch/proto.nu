use ../decodemongo.nu *

let rotated = (ls log/beelzebub.json.*.gz | get name)

def tcp-of [f: string] {
  try {
    polars open $f -t ndjson --infer-schema 5000
    | polars get event | polars unnest event
    | polars filter ((polars col Protocol) == 'TCP')
    | polars select DateTime SourceIp SourcePort Msg Description CommandRaw Status
    | polars collect
  } catch { null }
}

let tcp = ($rotated | each { |f| tcp-of $f } | where $it != null
  | reduce {|it, acc| $it | polars concat $acc } | polars collect)
print $"tcp events: ($tcp | polars into-nu | length)"

let tcpnu = ($tcp | polars into-nu)
print "--- decoded mongo headers grouped by op ---"
print ($tcpnu | each { |r|
  let raw = ($r.CommandRaw | default "" | into string)
  if ($raw | str length) > 0 { decode-command $raw } else { {op: 0, claimed: 0, actual: 0, is_attack: false, preview: "EMPTY"} }
} | group-by op | items {|k,v| {op: $k, n: ($v | length), attacks: ($v | get is_attack | uniq)}})
print "--- tcp unique attackers ---"
print ($tcpnu | get SourceIp | uniq | length)
print "--- tcp date range ---"
print ($tcpnu | get DateTime | sort | first)
print ($tcpnu | get DateTime | sort | last)
print "--- tcp ports ---"
print ($tcpnu | polars into-df | polars get SourcePort | polars into-nu | length)
