# Prototype 7 : chargeur unifié (gz + flux live), schéma normalisé
use ../decodemongo.nu *

def load-raw [path: string] {
  polars open $path -t ndjson --infer-schema 5000
  | try { polars get event
          | polars unnest event
          # HeadersMap est un Struct dont les clés varient d'un fichier à l'autre :
          # on le sérialise en JSON pour que tous les schémas soient identiques.
          | polars with-column [(polars col HeadersMap | polars cast str | polars as HeadersMap)] }
}

let gz_files = (ls log/beelzebub.json.*.gz | get name)
let live = "log/beelzebub.json"

print "--- chargement ---"
let raws = ($gz_files | append $live | each {|f| print $"  ($f)"; load-raw $f })
print $"fichiers chargés: ($raws | length)"

let all = ($raws | reduce {|it, acc| polars concat --diagonal $it $acc })
let allc = $all | polars collect
print "--- colonnes dispo ---"
print ($allc | polars columns | polars into-nu | each {|x| $x})
print $"events bruts: ($allc | polars into-nu | length)"

let norm_ssh = ($allc | polars filter (polars col Protocol == "SSH") | polars into-nu)
let norm_http = ($allc | polars filter (polars col Protocol == "HTTP") | polars into-nu)
let norm_tcp = ($allc | polars filter (polars col Protocol == "TCP") | polars into-nu)
let norm_tel = ($allc | polars filter (polars col Protocol == "TELNET") | polars into-nu)
print $"SSH=($norm_ssh | length) HTTP=($norm_http | length) TCP=($norm_tcp | length) TELNET=($norm_tel | length)"

let dedup_all = ($allc | polars unique --subset [ID Protocol Msg Handler DateTime] | polars into-nu | length)
print $"dédupliqué (ID+Proto+Msg+Handler+DateTime): ($dedup_all)"

print "--- TCP par Description ---"
print ($norm_tcp | group-by Description | items {|k, v| {desc: (if ($k | is-empty) { "(fin session)" } else { $k }), n: ($v | length)} } | sort-by -r n | first 15)

print "--- MongoDB decode ---"
let mongo = ($norm_tcp | where Description =~ "MongoDB")
let dec = ($mongo | get -o CommandRaw | default [] | where {|c| ($c | into string | str length) >= 16 } | each {|c| decode-command ($c | into string) })
print ($dec | group-by op | items {|k, v| {op: $k, n: ($v | length)} } | sort-by -r n | first 10)
