# proto14 : sémantique TCP correcte par phase + mesure des pertes de dédup
let files = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"

def load-tcp [p: string] {
  let b = (polars open $p -t ndjson --infer-schema 5000
    | try { polars get event | polars unnest event | polars filter ((polars col Protocol) == "TCP") })
  let cols: list<string> = ($b | polars columns)
  let b2 = (if ("CommandRaw" in $cols) { $b } else { $b | polars with-column [(polars lit "" | polars as CommandRaw)] })
  let b3 = (if ("Status" in $cols) { $b2 } else { $b2 | polars with-column [(polars lit "" | polars as Status)] })
  $b3 | polars select [DateTime SourceIp SourcePort ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]
}

let rawlf = ($files | each { load-tcp $in } | reduce {|it, acc| $it | polars concat $acc })
let ALLCOLS = [DateTime SourceIp SourcePort ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]
let raw = ($rawlf | polars collect)
print $"tcp brut: ($raw | polars into-nu | length)"

let u = ($rawlf | polars unique --subset $ALLCOLS | polars collect)
print $"tcp unique plein: ($u | polars into-nu | length)"
print $"tcp unique subset ID+Msg+Handler+DateTime: ($rawlf | polars unique --subset [ID Msg Handler DateTime] | polars collect | polars into-nu | length)"

print "\n=== Sessions (New TCP Session) par honeynet ==="
print ($u | polars filter ((polars col Msg) == "New TCP Session")
  | polars group-by Description
  | polars agg [(polars col ID | polars count | polars as Sessions)
                (polars col SourceIp | polars n-unique | polars as IPs)
                (polars col DateTime | polars min | polars as First)
                (polars col DateTime | polars max | polars as Last)]
  | polars sort-by -r [true] Sessions | polars into-nu)

print "\n=== Sondes stateless (New TCP attempt) par honeynet ==="
print ($u | polars filter ((polars col Msg) == "New TCP attempt")
  | polars group-by Description
  | polars agg [(polars col ID | polars count | polars as Attempts)
                (polars col SourceIp | polars n-unique | polars as IPs)]
  | polars sort-by -r [true] Attempts | polars into-nu)

print "\n=== Interactions (payload) par honeynet ==="
print ($u | polars filter ((polars col Msg) == "TCP Session Interaction")
  | polars group-by Description
  | polars agg [(polars col ID | polars count | polars as Interactions)
                (polars col ID | polars n-unique | polars as SessionsPayload)
                (polars col SourceIp | polars n-unique | polars as IPs)]
  | polars sort-by -r [true] Interactions | polars into-nu)

print "\n=== End TCP Session : Description vide ? ==="
print ($u | polars filter ((polars col Msg) == "End TCP Session")
  | polars with-column [((polars col Description) == "" | polars as descVide)]
  | polars group-by descVide | polars agg [(polars col ID | polars count | polars as n)]
  | polars into-nu)

print "\n=== End TCP Session : SourceIp vide ? ==="
print ($u | polars filter ((polars col Msg) == "End TCP Session")
  | polars with-column [((polars col SourceIp) == "" | polars as ipVide)]
  | polars group-by ipVide | polars agg [(polars col ID | polars count | polars as n)]
  | polars into-nu)

print "\n=== CommandRaw non vide par honeynet ==="
print ($u | polars filter ((polars col CommandRaw) != "")
  | polars group-by Description
  | polars agg [(polars col CommandRaw | polars count | polars as n)]
  | polars sort-by -r [true] n | polars into-nu)
