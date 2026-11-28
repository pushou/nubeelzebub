use ../decodemongo.nu [decode-command]

# Colonnes communes a tous les evenements Beelzebub (schema normalise)
const EVENT_COLS = [
  ID, DateTime, Protocol, RemoteAddr, SourceIp, SourcePort, User, Password,
  Client, Handler, Msg, Description, Status, Environ, Command, CommandOutput,
  CommandRaw, HTTPMethod, RequestURI, HostHTTPRequest, UserAgent, Headers,
  Cookies, Body, TLSServerName
]

const NINFER = 200000

# liste des fichiers de log (rotates .gz + flux courant compressé)
# le .bak (juin 2026, schéma sans CommandRaw) a été supprimé : plus à traiter
def log-files [] {
  let rotated = (ls log/beelzebub.json.*.gz | get name | each {|f| $f | path expand | into string})
  let stream = (ls log/beelzebub.json.gz | where size > 0b | get name
    | each {|f| $f | path expand | into string})
  ($rotated | append $stream) | uniq
}

# evenements d'un fichier -> NuDataFrame normalise + colonne _src
def event-frame [f: string] {
  polars open $f -t ndjson --infer-schema $NINFER
  | polars filter ((polars col event) | polars is-not-null)
  | polars get event
  | polars unnest event
  | polars select $EVENT_COLS
  | polars with-column [((polars lit $f) | polars as _src)]
  | polars collect
}

# lignes de journalisation systeme (Init service, ...) -> registre des honeynets
def init-frame [f: string] {
  polars open $f -t ndjson --infer-schema $NINFER
  | polars select [level msg]
  | polars filter ((polars col msg) | polars is-not-null)
  | polars with-column [((polars lit $f) | polars as _src)]
  | polars collect
}

let files = (log-files)
print $"fichiers de log: ($files | length)"

let t0 = (date now)
let events = ($files | each {|f| event-frame $f } | reduce {|it, acc| $it | polars concat $acc } | polars into-nu)
let inits = ($files | each {|f| init-frame $f } | reduce {|it, acc| $it | polars concat $acc } | polars into-nu)
print $"evenements bruts: ($events | length) / lignes de log: ($inits | length)"

print "--- dedup par ID ---"
let dedup = ($events | group-by ID --to-table | each {|g| $g.items.0 })
print $"   apres dedup: ($dedup | length)"

print "--- protocoles ---"
print ($dedup | group-by Protocol --to-table | select group items | each {|r| {proto: $r.group, n: ($r.items | length)} } | sort-by -r n)

print "--- handlers ( honeypots ) ---"
print ($dedup | get handler | uniq -c | sort-by -r count | first 15)

print "--- init service ---"
print ($inits | get msg | where $in =~ 'Init service' | uniq)

print "--- mongo decode (10) ---"
$dedup | where command_raw != null and command_raw != "" | first 5 | each {|e|
  print ($e | decode-command)
}
