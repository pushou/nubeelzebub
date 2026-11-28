# proto11 : analyse du SEUL fichier live log/beelzebub.json (non compressé).
# Un seul frame, eager, ~1.6 Mo : aucune pression mémoire.

let src = "log/beelzebub.json"

let df = (polars open $src -t ndjson --infer-schema 50000 --eager
  | polars get event
  | polars unnest event
  | polars with-column [(polars col HeadersMap | polars cast str | polars as HeadersMap)])

print "--- 0. total ---"
print ($df | polars group-by Protocol | polars agg [(polars col ID | polars count | polars as n)] | polars sort-by -r [true] n | polars into-nu)

print "\n--- 1. protocole x Msg ---"
print ($df | polars group-by [Protocol Msg]
  | polars agg [(polars col ID | polars count | polars as n)]
  | polars sort-by -r [true] n | polars into-nu)

print "\n--- 2. dédoublonnage (ID+Protocol+Msg+Handler+DateTime) ---"
let brut = ($df | polars group-by Protocol | polars agg [(polars col ID | polars count | polars as n)] | polars into-nu | get n | math sum)
let dd = ($df | polars unique --subset [ID Protocol Msg Handler DateTime]
  | polars group-by Protocol | polars agg [(polars col ID | polars count | polars as n)]
  | polars into-nu | get n | math sum)
print $"brut=($brut) dédupliqué=($dd)"

print "\n--- 3. TCP par honeypot ---"
print ($df | polars filter ((polars col Protocol) == "TCP")
  | polars group-by [(polars col Description | polars fill-null "(fin de session)")]
  | polars agg [
      (polars col ID | polars count | polars as evenements)
      (polars col ID | polars n-unique | polars as sessions)
      (polars col SourceIp | polars n-unique | polars as ips)
    ]
  | polars sort-by -r [true] evenements | polars into-nu)

print "\n--- 4. HTTP par honeypot ---"
print ($df | polars filter ((polars col Protocol) == "HTTP")
  | polars group-by [(polars col Description | polars fill-null "(vide)")]
  | polars agg [
      (polars col ID | polars count | polars as evenements)
      (polars col SourceIp | polars n-unique | polars as ips)
    ]
  | polars sort-by -r [true] evenements | polars into-nu)

print "\n--- 5. TELNET detail ---"
print ($df | polars filter ((polars col Protocol) == "TELNET")
  | polars select [DateTime SourceIp User Password Msg Handler Description]
  | polars into-nu)
