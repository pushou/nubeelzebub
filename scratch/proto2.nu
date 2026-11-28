use ../decodemongo.nu *

# Une seule passe: concat lazy de toutes les frames, un seul collect
def frames [] {
  (ls log/beelzebub.json.*.gz | get name)
  | append (ls log/beelzebub.json | where size > 0b | get name)
}

def evframe [f: string] {
  polars open $f -t ndjson --infer-schema 5000
  | polars get event
  | polars filter ((polars col event) | polars is-not-null)
  | polars unnest event
}

let all = (frames
  | each { |f| print $"load ($f)"; evframe $f }
  | reduce {|it, acc| $it | polars concat $acc }
  | polars select Protocol DateTime SourceIp SourcePort User Password Command CommandRaw Msg Description Handler HTTPMethod RequestURI Body HostHTTPRequest TLSServerName Client Status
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
