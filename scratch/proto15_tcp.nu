let files = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"

def load-tcp [p: string] {
  let b = (polars open $p -t ndjson --infer-schema 5000
    | try { polars get event | polars unnest event | polars filter ((polars col Protocol) == "TCP") })
  let cols: list<string> = ($b | polars columns)
  let b2 = (if ("CommandRaw" in $cols) { $b } else { $b | polars with-column [(polars lit "" | polars as CommandRaw)] })
  let b3 = (if ("Status" in $cols) { $b2 } else { $b2 | polars with-column [(polars lit "" | polars as Status)] })
  $b3 | polars select [DateTime SourceIp SourcePort ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]
}

let ALLCOLS = [DateTime SourceIp SourcePort ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]
let lf = ($files | each { load-tcp $in } | reduce {|it, acc| $it | polars concat $acc })
let df = ($lf | polars unique --subset $ALLCOLS | polars collect)

print "\n=== SESSIONS (New TCP Session) ==="
print ($df | polars filter ((polars col Msg) == "New TCP Session")
  | polars group-by Description
  | polars agg [(polars col ID | polars count | polars as Sessions)
                (polars col SourceIp | polars n-unique | polars as IPs)]
  | polars sort-by -r [true] Sessions | polars into-nu)

print "\n=== INTERACTIONS (payload) ==="
print ($df | polars filter ((polars col Msg) == "TCP Session Interaction")
  | polars group-by Description
  | polars agg [(polars col ID | polars count | polars as Inter)
                (polars col ID | polars n-unique | polars as SessPayload)
                (polars col SourceIp | polars n-unique | polars as IPs)]
  | polars sort-by -r [true] Inter | polars into-nu)

print "\n=== FENETRE TEMPORELLE par honeynet (tous Msg) ==="
print ($df | polars filter ((polars col Description) != "")
  | polars group-by Description
  | polars agg [(polars col DateTime | polars min | polars as First)
                (polars col DateTime | polars max | polars as Last)]
  | polars sort-by -r [true] First | polars into-nu)

print "\n=== Top IP TCP ==="
print ($df | polars filter ((polars col SourceIp) != "")
  | polars get SourceIp | polars value-counts
  | polars sort-by -r [true] count | polars first 12 | polars into-nu)

print "\n=== Multi-honeynets par IP ==="
print ($df | polars filter ((polars col SourceIp) != "")
  | polars select [SourceIp Description] | polars unique --subset [SourceIp Description]
  | polars group-by SourceIp | polars agg [(polars col Description | polars count | polars as hp)]
  | polars sort-by -r [true] hp | polars first 12 | polars into-nu)

print "\n=== MongoDB: User/Password/Status presents ? ==="
print ($df | polars filter ((polars col Description) == "MongoDB 4.4.0")
  | polars group-by [Status] | polars agg [(polars col ID | polars count | polars as n)] | polars into-nu)
print ($df | polars filter ((polars col User) != "") | polars group-by [Description]
  | polars agg [(polars col User | polars count | polars as n)] | polars into-nu)

print "\n=== RDP: Status / Handlers ==="
print ($df | polars filter ((polars col Description) == "Windows Remote Desktop Service")
  | polars group-by [Handler] | polars agg [(polars col ID | polars count | polars as n)]
  | polars sort-by -r [true] n | polars first 12 | polars into-nu)

print "\n=== VNC / MSSQL / SMB / Redis: payloads lisibles (Command non binaire) ==="
print ($df | polars filter ((polars col Msg) == "TCP Session Interaction")
  | polars select [Description Command CommandOutput] | polars first 8 | polars into-nu)
