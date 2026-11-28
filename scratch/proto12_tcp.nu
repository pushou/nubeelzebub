# proto12 : chargeur TCP, motif IDENTIQUE au script d'origine
# (projection étroite -> concat -> collect). Pic mémoire mesuré du SSH d'origine : 240 Mo.
# La projection étroite est la clé : le crash venait des 26 colonnes dont HeadersMap (struct).

let COLS = [DateTime SourceIp Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]

def load-tcp [path: string] {
  let base = (polars open $path -t ndjson --infer-schema 5000
    | try { polars get event | polars unnest event | polars filter ((polars col Protocol) == "TCP") })
  let cols: list<string> = ($base | polars columns)
  if ("CommandRaw" in $cols) {
    $base | polars select ($COLS)
  } else {
    # vieux fichiers sans CommandRaw/CommandOutput : on crée la colonne vide
    $base | polars with-column [(polars lit "" | polars as CommandRaw)] | polars select ($COLS)
  }
}

let frames = (ls log/beelzebub.json.*.gz | get name | append "log/beelzebub.json" | each { load-tcp $in })
print $"frames rendus: ($frames | length)"

let dftcp = (polars concat ...$frames | polars collect)
print $"tcp events: ($dftcp | polars into-nu | length)"

print "--- TCP par honeypot ---"
print ($dftcp | polars group-by [(polars col Description | polars fill-null "(fin de session)")]
  | polars agg [
      (polars col ID | polars count | polars as ev)
      (polars col ID | polars n-unique | polars as sessions)
      (polars col SourceIp | polars n-unique | polars as ips)
    ]
  | polars sort-by -r [true] ev
  | polars into-nu | str join (char nl))
