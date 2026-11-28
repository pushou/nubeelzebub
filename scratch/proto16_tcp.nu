let files = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"

def load-tcp [p: string] {
  let b = (polars open $p -t ndjson --infer-schema 5000
    | try { polars get event | polars unnest event | polars filter ((polars col Protocol) == "TCP") })
  let cols: list<string> = ($b | polars columns)
  let b2 = (if ("CommandRaw" in $cols) { $b } else { $b | polars with-column [(polars lit "" | polars as CommandRaw)] })
  let b3 = (if ("Status" in $cols) { $b2 } else { $b2 | polars with-column [(polars lit "" | polars as Status)] })
  $b3 | polars select [DateTime SourceIp SourcePort ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]
}

let lf = ($files | each { load-tcp $in } | reduce {|it, acc| $it | polars concat $acc })
let df = ($lf | polars unique --subset [DateTime SourceIp SourcePort ID Msg Handler Description Command CommandRaw CommandOutput Status User Password] | polars collect)

def show [t: string, $e] { print $"\n== ($t) =="; ($e | transpose -rd | to tsv | print) }

show "SESSIONS par honeynet" ($df | polars filter ((polars col Msg) == "New TCP Session")
  | polars group-by Description
  | polars agg [(polars col ID | polars count | polars as Sessions)
                (polars col SourceIp | polars n-unique | polars as IPs)]
  | polars sort-by -r [true] Sessions | polars into-nu)

show "INTERACTIONS par honeynet" ($df | polars filter ((polars col Msg) == "TCP Session Interaction")
  | polars group-by Description
  | polars agg [(polars col ID | polars count | polars as Inter)
                (polars col ID | polars n-unique | polars as SessPayload)
                (polars col SourceIp | polars n-unique | polars as IPs)]
  | polars sort-by -r [true] Inter | polars into-nu)

show "SONDES stateless par honeynet" ($df | polars filter ((polars col Msg) == "New TCP attempt")
  | polars group-by Description
  | polars agg [(polars col ID | polars count | polars as Attempts)
                (polars col SourceIp | polars n-unique | polars as IPs)]
  | polars sort-by -r [true] Attempts | polars into-nu)

show "FINENETRE par honeynet" ($df | polars filter ((polars col Description) != "")
  | polars group-by Description
  | polars agg [(polars col DateTime | polars min | polars as First)
                (polars col DateTime | polars max | polars as Last)]
  | polars sort-by [true] First | polars into-nu)

show "HANDLERS par honeynet" ($df | polars filter ((polars col Handler) != "")
  | polars group-by [Description Handler]
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars sort-by -r [true] n | polars into-nu)

show "STATUTs par honeynet" ($df | polars filter ((polars col Description) != "")
  | polars group-by [Description Status]
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars sort-by [true] Description | polars into-nu)
