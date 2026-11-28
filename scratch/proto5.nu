use ../decodemongo.nu [decode-command]

const EVENT_COLS = [
  ID, DateTime, Protocol, RemoteAddr, SourceIp, SourcePort, User, Password,
  Client, Handler, Msg, Description, Status, Environ, Command, CommandOutput,
  CommandRaw, HTTPMethod, RequestURI, HostHTTPRequest, UserAgent, Headers,
  Cookies, Body, TLSServerName
]

def file-kind [f: string] {
  if $f =~ '\.bak$' { "json" } else if $f =~ '\.gz$' { "gz" } else { "raw" }
}

# charge un fichier de log -> NuLazyFrame au schéma normalisé + colonne _src
def load-file [f: string] {
  let kind = file-kind $f
  let df = if $kind == "json" {
    polars open $f -t ndjson --infer-schema 200000
  } else {
    polars open $f -t ndjson --infer-schema 100
  }
  $df
  | polars filter ((polars col event) | polars is-not-null)
  | polars unnest event
  | polars select $EVENT_COLS
  | polars with-column [
      ((polars lit $f) | polars as _src)
    ]
  | polars collect
}

let files = [
  (ls log/beelzebub.json.*.gz | get name | path expand | sort -i | each {|f| $f|into string}),
  ($env.PWD | path join "log/beelzebub.json.gz" | into string),
  ($env.PWD | path join "log/beelzebub.json.bak" | into string)
] | flatten | where {|f| $f | path exists } | uniq

print $"fichiers: ($files | length)"
let t0 = (date now)
let lf = ($files | each {|f| load-file $f } | reduce {|it, acc| $it | polars concat $acc })
let raw = ($lf | polars into-nu)
print $"chargement termine / lignes=($raw | length)"
print $"   msg non vides: (($raw | get msg | where $in != null) | length)"
print "--- dedup par ID ---"
let dedup = ($raw | group-by ID --to-table | each {|g| $g.items.0 })
print $"   après dedup: ($dedup | length)"
print "--- honeynets (msg) ---"
$raw | get msg | where $in != null | uniq | each {|m| print $"   ($m)" }
print "--- protocoles ---"
$dedup | group-by Protocol --to-table | select group items | each {|r| print $"   ($r.group): ($r.items | length)" }
