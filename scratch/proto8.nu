# Prototype 8 : 100 % LAZY — jamais de dataframe complet en mémoire nushell.
# Règle : on ne "collect"/"into-nu" que des résultats petits (agrégats, filtres ciblés).
use ../decodemongo.nu *

def load-raw [path: string] {
  polars open $path -t ndjson --infer-schema 5000
  | try { polars get event
          | polars unnest event
          # HeadersMap : Struct à clés variables → string pour schémas identiques
          | polars with-column [(polars col HeadersMap | polars cast str | polars as HeadersMap)] }
}

let gz_files = (ls log/beelzebub.json.*.gz | get name)
let live = "log/beelzebub.json"

# LazyFrame unique : concat diagonale paresseuse (reste lazy, rien ne matérise)
let lf = (($gz_files | append $live)
  | each { load-raw $in }
  | reduce {|it, acc| polars concat --diagonal $it $acc })

print "--- agrégats (tout lazy) ---"

# 1. Compte par protocole + Msg
print ($lf | polars group-by [Protocol Msg]
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars sort-by -r [true] n
  | polars collect | polars into-nu)

# 2. Dédoublonnage : clé composite (ID Protocol Msg Handler DateTime)
# (le comptage passe par group-by/agg : 'polars len' seul produit une expression)
let brut = ($lf | polars group-by Protocol
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars collect | polars into-nu | get n | math sum)
let dd = ($lf | polars unique --subset [ID Protocol Msg Handler DateTime]
  | polars group-by Protocol
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars collect | polars into-nu | get n | math sum)
print $"brut=($brut) dédupliqué=($dd)"

# 3. TCP : stats par honeypot (Description) côté sessions uniquement
print ($lf | polars filter ((polars col Protocol) == "TCP")
  | polars group-by [(polars col Description | polars fill-null "(fin session)")]
  | polars agg [
      (polars col ID | polars count | polars as evenements)
      (polars col ID | polars n-unique | polars as sessions)
      (polars col SourceIp | polars n-unique | polars as ips)
    ]
  | polars sort-by -r [true] evenements
  | polars collect | polars into-nu)

# 4. MongoDB : décodage des CommandRaw (filtre lazy → petite requête, puis into-nu)
let mongo_raw = ($lf | polars filter ((polars col Description | polars fill-null "") | polars contains "MongoDB")
  | polars filter (polars col CommandRaw | polars is-not-null)
  | polars select [ID DateTime SourceIp CommandRaw Command Handler]
  | polars collect | polars into-nu
  | where {|r| ($r.CommandRaw | into string | str length) >= 16 })
print $"mongo brut à décoder: ($mongo_raw | length)"
let dec = ($mongo_raw | each {|r| decode-command ($r.CommandRaw | into string) })
print ($dec | group-by op | items {|k, v| {op: $k, n: ($v | length)} } | sort-by -r n)
