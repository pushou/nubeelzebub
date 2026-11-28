# proto10 : analyse sur les parquet (lazy), modèle nukunai.
# Les parquet sont déjà aplatis (event unnesté) par proto9_convert.nu.
# Règle absolue : jamais de polars into-nu sur un frame complet ;
# seuls des agrégats/filtres réduits passent en nushell.

let parts = (ls log/parquet/*.parquet | get name)
print $"($parts | length) parquet"

# IMPORTANT : la concat LAZY de dizaines de frames fait exploser la RAM dans le
# plugin polars (explose > 8 Go même sur 3 Mo de données). Sur des parquet
# déjà convertis (fichiers petits), on ouvre en EAGER : pic mémoire ~50 Mo.
let lf = ($parts
  | each { polars open $in --eager }
  | reduce {|it, acc| polars concat --diagonal $it $acc })

print "--- 1. protocole x msg ---"
print ($lf | polars group-by [Protocol Msg]
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars sort-by -r [true] n
  | polars collect | polars into-nu)

print "--- 2. dedup clé composite ---"
let brut = ($lf | polars group-by Protocol
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars collect | polars into-nu | get n | math sum)
let dd = ($lf | polars unique --subset [ID Protocol Msg Handler DateTime]
  | polars group-by Protocol
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars collect | polars into-nu | get n | math sum)
print $"brut=($brut) dédupliqué=($dd)"

print "--- 3. TCP par honeypot (Description) ---"
print ($lf | polars filter ((polars col Protocol) == "TCP")
  | polars group-by [(polars col Description | polars fill-null "(fin session)")]
  | polars agg [
      (polars col ID | polars count | polars as evenements)
      (polars col ID | polars n-unique | polars as sessions)
      (polars col SourceIp | polars n-unique | polars as ips)
    ]
  | polars sort-by -r [true] evenements
  | polars collect | polars into-nu)

print "--- 4. HTTP par honeypot (Description) ---"
print ($lf | polars filter ((polars col Protocol) == "HTTP")
  | polars group-by [(polars col Description | polars fill-null "(vide)")]
  | polars agg [
      (polars col ID | polars count | polars as evenements)
      (polars col SourceIp | polars n-unique | polars as ips)
    ]
  | polars sort-by -r [true] evenements
  | polars collect | polars into-nu)
