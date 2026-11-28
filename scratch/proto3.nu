use ../decodemongo.nu *

let COLS = [DateTime SourceIp SourcePort Protocol User Password Command CommandRaw Msg Description Handler HTTPMethod RequestURI Body HostHTTPRequest TLSServerName Client Status]

def evframe [f: string] {
  polars open $f -t ndjson --infer-schema 5000
  | polars get event
  | polars filter ((polars col event) | polars is-not-null)
  | polars unnest event
  | polars select ($COLS | str join ", ")
}

let all = ((ls log/beelzebub.json.*.gz | get name)
  | append (ls log/beelzebub.json | where size > 0b | get name)
  | each { |f| evframe $f }
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect)

let t = ($all | polars into-nu)
print $"total events: ($t | length)"
print "--- par protocole ---"
print ($t | group-by Protocol | items {|k,v| {proto: $k, n: ($v | length)}} | sort-by -r n)
print "--- descriptions par protocole ---"
print ($t | select Protocol Description | uniq | sort-by Protocol)
print "--- dates min/max ---"
print ($t | get DateTime | compact | sort | first)
print ($t | get DateTime | compact | sort | last)
print "--- TCP decode mongo ---"
let tcp = ($t | where Protocol == "TCP")
print ($tcp | each { |r| let raw = ($r.CommandRaw | default "" | into string)
   if ($raw | str length) > 0 { decode-command $raw } else { {op: 0, claimed: 0, actual: 0, is_attack: false, preview: "EMPTY"} }
 } | group-by op | items {|k,v| {op: $k, n: ($v | length)}})
print "--- tcp unique src ips ---"
print ($tcp | get SourceIp | uniq | length)
