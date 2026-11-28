use ../decodemongo.nu *

let ev = (polars open log/beelzebub.json.1.gz -t ndjson --infer-schema 5000
  | polars get event | polars unnest event
  | polars filter ((polars col Protocol) == "TCP")
  | polars filter ((polars col Description) == "MongoDB 4.4.0")
  | polars filter ((polars col CommandRaw) != "")
  | polars select [Msg CommandRaw]
  | polars first 5
  | polars collect | polars into-nu)

print $"($ev | length) exemples"
$ev | each { |r|
  let d = (decode-command $r.CommandRaw)
  print $"Msg=($r.Msg) claimed=($d.claimed) actual=($d.actual) op=($d.op) attack=($d.is_attack)"
}
