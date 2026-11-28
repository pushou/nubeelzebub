# proto13 : chargeur UNIFIÉ mémoire-sûr, fidèle au motif d'origine.
# Clé anti-crash : projection ÉTROITE par protocole (jamais les 26 colonnes
# complètes avec HeadersMap struct). gz + flux live ensemble.

let filelist = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"

# ---- SSH (comme l'origine, + colonne ID/Msg pour dédup) ----
let dfssh = ($filelist
  | each { polars open $in -t ndjson --infer-schema 5000
          | try { polars get event | polars unnest event
                  | polars filter ((polars col Protocol) == 'SSH')
                  | polars select [User Password DateTime RemoteAddr Protocol Command SourceIp ID Msg Handler Description] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect)

# ---- HTTP (comme l'origine, + ID/Msg/Handler) ----
let dfhttp = ($filelist
  | each { polars open $in -t ndjson --infer-schema 5000
          | try { polars get event | polars unnest event
                  | polars filter ((polars col Protocol) == 'HTTP')
                  | polars select [DateTime RemoteAddr Protocol SourceIp Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName Description ID Msg Handler] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect)

# ---- TCP (nouveau, CommandRaw comblé pour vieux fichiers) ----
def load-tcp [path: string] {
  let base = (polars open $path -t ndjson --infer-schema 5000
    | try { polars get event | polars unnest event | polars filter ((polars col Protocol) == 'TCP') })
  let cols: list<string> = ($base | polars columns)
  let b2 = (if ("CommandRaw" in $cols) { $base } else { $base | polars with-column [(polars lit "" | polars as CommandRaw)] })
  $b2 | polars select [DateTime SourceIp Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]
}
let dftcp = ($filelist | each { load-tcp $in } | reduce {|it, acc| $it | polars concat $acc } | polars collect)

# ---- TELNET (nouveau) ----
let dftel = ($filelist
  | each { polars open $in -t ndjson --infer-schema 5000
          | try { polars get event | polars unnest event
                  | polars filter ((polars col Protocol) == 'TELNET')
                  | polars select [DateTime SourceIp Protocol ID Msg Handler Description User Password Command Status] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect)

print $"SSH=($dfssh | polars into-nu | length)  HTTP=($dfhttp | polars into-nu | length)  TCP=($dftcp | polars into-nu | length)  TELNET=($dftel | polars into-nu | length)"
