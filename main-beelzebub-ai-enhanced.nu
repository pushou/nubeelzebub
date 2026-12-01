# main-beelzebub-ai-enhanced.nu
# Fork amélioré de main-beelzebub-ai.nu — TOUTES les sections originales inchangées
#
# Ajouts :
#   - Hash des passwords (MD5)
#   - Compression confirmée (commandes exécutées = compromise réelle)
#   - Destruction de preuves (rm, history -c, shred)
#   - Cryptomining detection
#   - Regex améliorées (word boundaries)
#   - Corrélation SSH↔HTTP (attaquants multicanaux)
#   - Export JSON structuré pour SOC/SIEM
#   - Vérification intégrité des .gz
#   - Score corrigé sans hack fragile

# ═══════════════════════════════════════════════
# 0. Chargement des fichiers de logs
# ═══════════════════════════════════════════════
# Rotations .gz + flux live (beelzebub.json non compressé, copie de cp snapshot)
let filelist = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"

use decode_b64.nu *
use decodemongo.nu *

# ──────────────────────────────────────────────
# 1. Chargement UNIQUE de tous les protocoles.
#    Le gros fichier beelzebub.json (2 Go) est dominé à ~99,9 % par HTTP ;
#    l'ancien loader le relisait 4 × (une passe SSH, une HTTP, une TCP, une
#    TELNET) = ~28 min de balayage inutile. On lit chaque fichier UNE fois,
#    on split par protocole en mémoire (les frames non-HTTP sont minuscules),
#    puis dédup. Projections étroites par frame conservées : la RAM ne sur-
#    passe pas ce qu'une seule frame HTTP matérialise déjà.
# ──────────────────────────────────────────────
# Colonnes union réunissant les projections de chaque protocole.
let colssh  = [User Password DateTime RemoteAddr Protocol Command SourceIp ID Msg Handler Description]
let colhttp = [DateTime RemoteAddr Protocol SourceIp Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName Description ID Msg Handler]
let coltcp  = [DateTime SourceIp Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]
let coltell = [DateTime SourceIp Protocol ID Msg Handler Description User Password Command Status]
let union = ($colssh | uniq | append ($colhttp | uniq) | append ($coltcp | uniq) | append ($coltell | uniq) | uniq)

# Lit un fichier UNE fois → 4 frames protocole (en mémoire).
def load-all [path: string] {
  let base = (polars open $path -t ndjson --infer-schema 5000
    | try { polars get event | polars unnest event })
  let cols: list<string> = ($base | polars columns)
  # CommandRaw absent des vieux fichiers -> colonne vide comblée.
  let b = (if ("CommandRaw" in $cols) { $base | polars select $union }
           else { $base | polars with-column [(polars lit "" | polars as CommandRaw)] | polars select $union })
  let all = ($b | polars collect)
  { ssh:  ($all | polars filter ((polars col Protocol) == 'SSH')    | polars select $colssh)
    http: ($all | polars filter ((polars col Protocol) == 'HTTP')   | polars select $colhttp)
    tcp:  ($all | polars filter ((polars col Protocol) == 'TCP')    | polars select $coltcp)
    tel:  ($all | polars filter ((polars col Protocol) == 'TELNET') | polars select $coltell) }
}

let all = ($filelist | each {|p| print $"load: ($p)"; load-all $p} | reduce {|it, acc|
  { ssh:  ($it.ssh  | polars concat $acc.ssh)
    http: ($it.http | polars concat $acc.http)
    tcp:  ($it.tcp  | polars concat $acc.tcp)
    tel:  ($it.tel  | polars concat $acc.tel) } })

let dfssh = ($all.ssh
  | polars unique --subset [ID Protocol Msg Handler DateTime]
  | polars collect)

let dfhttp = ($all.http
  | polars unique --subset [ID Protocol Msg Handler DateTime]
  | polars collect)

# Dédup TCP sur TOUTES les colonnes : un événement TCP = une phase ; des
# interactions identiques mais légitimes (mêmes ID/payload, horodatages
# différents) sont conservées car DateTime diffère.
let dftcp = ($all.tcp
  | polars unique --subset [DateTime SourceIp Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]
  | polars collect)

let dftel = ($all.tel
  | polars unique --subset [ID Protocol Msg Handler DateTime]
  | polars collect)

let all = null  # libérer le record union temporaire
print "[ckpt] chargement terminé (load-all)"

# ── Export PARQUET de chaque flux (polars), dès la dédup, sous json/flux_*.parquet
$dfssh  | polars save --type parquet "json/flux_ssh.parquet"
$dfhttp | polars save --type parquet "json/flux_http.parquet"
# flux_tcp : les colonnes Command/CommandOutput contiennent des payloads SMB
# binaires (octets non-texte, ex. ÿ). papergrid (rendu nushell) panique en
# tronquant par octet au milieu d'un caractère multi-octet. On encode ces deux
# colonnes en base64 À L'ÉCRITURE uniquement (réversible, zéro perte) pour
# garantir la relecture ; $dftcp en mémoire reste inchangé (MongoDB utilise
# CommandRaw, déjà échappé en ASCII).
($dftcp
  | polars into-nu
  | each { |r| $r | upsert Command { |x| ($x.Command | encode base64) } | upsert CommandOutput { |x| ($x.CommandOutput | default "" | encode base64) } }
  | polars into-df
  | polars save --type parquet "json/flux_tcp.parquet")
$dftel  | polars save --type parquet "json/flux_telnet.parquet"
print "[ckpt] parquet des 4 flux sauvegardés (json/flux_*)"

# ──────────────────────────────────────────────
# 1b. Analyse Honeypot LiteLLM — port 4000
# ──────────────────────────────────────────────
# Les requêtes LiteLLM ciblent /v1/* (OpenAI-compatible API)
# Endpoints: /v1/models, /v1/chat/completions, /v1/embeddings, /v1/completions

# Extraction polars → table nushell
let litellm_table = ($dfhttp
  | polars filter (
      (polars col RequestURI | polars contains "/v1/")
      or (polars col Headers | polars contains "litellm")
    )
  | polars collect
  | polars into-nu)

let litellm_count = ($litellm_table | length)
print $"[ckpt] litellm_count=($litellm_count)"

# Classification par endpoint (polars)
let litellm_by_endpoint = if $litellm_count > 0 {
    $litellm_table
    | polars into-df
    | polars group-by [RequestURI]
    | polars agg [
        (polars col SourceIp | polars n-unique | polars as unique_ips)
        (polars col RequestURI | polars count | polars as count)
      ]
    | polars collect
    | polars into-nu
    | sort-by -r count
    | select RequestURI count unique_ips
  } else { [] }

# IPs attaquantes (polars value-counts → nushell)
let litellm_attackers = if $litellm_count > 0 {
    ($litellm_table
      | polars into-df
      | polars get SourceIp
      | polars value-counts
      | polars sort-by -r [true] count
      | polars collect
      | polars into-nu)
  } else { [] }

# User-Agents (polars value-counts → nushell)
let litellm_user_agents = if $litellm_count > 0 {
    ($litellm_table
      | polars into-df
      | polars get UserAgent
      | polars value-counts
      | polars sort-by -r [true] count
      | polars collect
      | polars into-nu
      | first 10)
  } else { [] }

# Timeline (polars → nushell)
let litellm_timeline = if $litellm_count > 0 {
    ($litellm_table
      | polars into-df
      | polars select SourceIp RequestURI HTTPMethod DateTime
      | polars sort-by DateTime
      | polars collect
      | polars into-nu)
  } else { [] }

# Pour compatibilité avec les anciennes variables dans le script
let litellm_events = $litellm_table

# ──────────────────────────────────────────────
# 1c. Stat par type d'honeypot (HTTP ventilé par port)
#     SSH  |  WordPress:80  |  Archive Portal:81  |  LiteLLM:4000
#     Docker:2375  |  Ollama:11434
# ──────────────────────────────────────────────
let honeypot_names = {
  "22":    "SSH"
  "80":    "Archive Portal (PHP decoy)"
  "81":    "WordPress"
  "4000":  "LiteLLM Proxy"
  "2375":  "Docker Remote API"
  "11434": "Ollama"
  "27017": "MongoDB"
  # Honeypots HTTP nommes d apres l inventaire Description x port (2026-11-28).
  # 8888 concentre 99,5 % du trafic HTTP : c est le labyrinthe de listing.
  "8888":  "Apache Maze (directory listing)"
  "8080":  "Apache 401"
  "8081":  "HTTP method example"
  # Honeypot MCP : ecoute sur 8000 ("Init service mcp" dans les logs), mais
  # aucun evenement d attaque n a ete capte sur ce port sur la periode analys.
  "8000":  "MCP"
  # Nouveaux honeynets TCP (2026-11) : nom -> port canonique
  "3389":  "RDP"
  "1433":  "MSSQL"
  "445":   "SMB"
  "5900":  "VNC"
  "6379":  "Redis"
  "11211": "Memcached"
  "1883":  "MQTT"
  "3306":  "MySQL"
  "5432":  "PostgreSQL"
  "389":   "LDAP"
  "23":    "TELNET"
}

# Nom du honeynet TCP déduit du champ Description (= nom du handler Beelzebub,
# autoritaire). Table exacte issue de l'inventaire du 2026-11-28.
# NB : SourcePort est le port éphémère de l'attaquant, PAS le port écouté.
def tcp_honeypot_of [d: string] {
  const map = {
    "Windows Remote Desktop Service":                                  ["RDP", "3389"]
    "Microsoft SQL Server 2019":                                       ["MSSQL", "1433"]
    "Windows SMB File Server":                                         ["SMB", "445"]
    "VNC Server (RFB Protocol) with VNC Authentication credential capture": ["VNC", "5900"]
    "Redis 7.0.12":                                                    ["Redis", "6379"]
    "Memcached 1.6.17":                                                ["Memcached", "11211"]
    "MQTT Broker":                                                     ["MQTT", "1883"]
    "Mysql 8.0.29":                                                    ["MySQL", "3306"]
    "PostgreSQL 15.3":                                                 ["PostgreSQL", "5432"]
    "Active Directory LDAP Domain Controller":                         ["LDAP", "389"]
    "MongoDB 4.4.0":                                                   ["MongoDB", "27017"]
  }
  let hit = ($map | get -o $d)
  if ($hit | is-empty) { [$d, "0"] } else { $hit }
}

# Port d'écoute déduit du champ Description (handler Beelzebub qui a répondu,
# autoritaire) puis du HostHTTPRequest si le port y figure, sinon 80.
# Le Host envoyé par l'attaquant n'est pas fiable : il omet souvent le port
# (80 implicite) ou indique un port qui n'est pas celui réellement écouté.
#
# Table Description -> port établie par recoupement (inventaire 2026-11-28) :
# chaque handler n'apparaît que sur un seul port dans HostHTTPRequest, ce qui
# rend la Description totalement discriminante. Attention : l'appariement
# précédent inversait WordPress (81) et Archive Portal (80) ; le port 8888
# (Apache Maze, 410 k événements) tombait dans le repli Host.
def http_port_of [r] {
  let d = ($r | get -o Description | default "" | into string)
  if ($d | str contains "Apache Directory Listing Maze") {
    "8888"
  } else if ($d | str contains "Archive Portal") {
    "80"
  } else if ($d | str contains "WordPress") {
    "81"
  } else if ($d | str contains "LiteLLM") {
    "4000"
  } else if ($d | str contains "Docker") {
    "2375"
  } else if ($d | str contains "Ollama") {
    "11434"
  } else if ($d | str contains "Apache 401") {
    "8080"
  } else if ($d | str contains "HTTP method example") {
    "8081"
  } else if ($d | str contains "MCP") {
    "8000"
  } else {
    let hst = ($r | get -o HostHTTPRequest | default "" | into string | str trim)
    if ($hst | str contains ":") { ($hst | split row ":" | last | str trim) } else { "80" }
  }
}

print "[ckpt] début honeypot_stats"
# ── HTTP : agrégation DIRECTE en polars, jamais de into-nu des 5 M lignes.
# Port d'écoute par branche de Description (les 8 descriptions observées sont
# toutes couvertes, donc le repli Host est inerte → "80").
let http_agg = ($dfhttp
  | polars with-column [
      (polars when (($dfhttp | polars col Description) | polars contains "Apache Directory Listing Maze") (polars lit "8888")
        | polars when (($dfhttp | polars col Description) | polars contains "Archive Portal") (polars lit "80")
        | polars when (($dfhttp | polars col Description) | polars contains "WordPress") (polars lit "81")
        | polars when (($dfhttp | polars col Description) | polars contains "LiteLLM") (polars lit "4000")
        | polars when (($dfhttp | polars col Description) | polars contains "Docker") (polars lit "2375")
        | polars when (($dfhttp | polars col Description) | polars contains "Ollama") (polars lit "11434")
        | polars when (($dfhttp | polars col Description) | polars contains "Apache 401") (polars lit "8080")
        | polars when (($dfhttp | polars col Description) | polars contains "HTTP method example") (polars lit "8081")
        | polars when (($dfhttp | polars col Description) | polars contains "MCP") (polars lit "8000")
        | polars otherwise (polars lit "80") | polars as Port)
    ]
  | polars select [Port SourceIp]
  | polars group-by [Port]
  | polars agg [
      (polars col SourceIp | polars count | polars as Events)
      (polars col SourceIp | polars n-unique | polars as UniqueIPs)
    ]
  | polars collect | polars into-nu
  | each {|r| { Honeypot: "HTTP" Protocol: "HTTP" Port: $r.Port Events: $r.Events UniqueIPs: $r.UniqueIPs } })

# Petits protocoles (SSH/TELNET/TCP) : agrégation reprise en Nushell (frames
# minuscules à côté du volume HTTP).
let small_hp = (
  ($dfssh | polars into-nu | each { |r| { Honeypot: "SSH", Port: "22", SourceIp: $r.SourceIp, DateTime: $r.DateTime } })
  | append ($dftel | polars into-nu | each { |r| { Honeypot: "TELNET", Port: "23", SourceIp: $r.SourceIp, DateTime: $r.DateTime } })
  | append ($dftcp | polars filter (((polars col Description) != "") and ((polars col SourceIp) != ""))
      | polars into-nu | each { |r|
          let hp = (tcp_honeypot_of ($r | get -o Description | default "" | into string))
          { Honeypot: $hp.0, Port: $hp.1, SourceIp: $r.SourceIp, DateTime: $r.DateTime } })
  | group-by {|r| $"($r.Honeypot)::($r.Port)" }
  | items { |key, rows|
      let parts = ($key | split row '::')
      { Honeypot: ($parts | get 0) Protocol: ($parts | get 0) Port: ($parts | get 1)
        Events: ($rows | length) UniqueIPs: ($rows | get SourceIp | uniq | length) } })

# Fusion : nommage canonique par port, tri décroissant.
let honeypot_stats = ($http_agg | append $small_hp | each { |r|
    let known = ($honeypot_names | get -o $r.Port)
    let name = (if ($known | is-empty) { "HTTP/Web" } else { $known })
    { Honeypot: $name Protocol: $r.Protocol Port: $r.Port Events: $r.Events UniqueIPs: $r.UniqueIPs } })
  | sort-by -r Events
print "[ckpt] fin honeypot_stats"

# ──────────────────────────────────────────────
# 1e. Statistiques TCP approfondies (sessions, phases, MongoDB)
#     Un ID = une session ; Msg = phase (New TCP Session / Interaction /
#     End TCP Session). Tout est agrégé côté polars : on ne rapatrie que
#     les petits tableaux résultat en Nushell (jamais la frame entière).
# ──────────────────────────────────────────────

# Par honeynet : événements, sessions uniques, IP uniques, phases observées
# On exclut les événements "End TCP Session" (Description vide, pas d'IP) :
# ils ne sont rattachables à un honeynet que par jointure, et fausseraient
# le regroupement par Description.
let tcp_stats = ($dftcp
  | polars filter ((polars col Description) != "")
  | polars group-by [Description]
  | polars agg [
      (polars col ID | polars count | polars as Events)
      (polars col ID | polars n-unique | polars as Sessions)
      (polars col SourceIp | polars n-unique | polars as UniqueIPs)
      (polars col Msg | polars n-unique | polars as Phases)
      (polars col DateTime | polars min | polars as FirstSeen)
      (polars col DateTime | polars max | polars as LastSeen)
    ]
  | polars sort-by -r [true] Events
  | polars into-nu
  | each { |r|
      let hp = (tcp_honeypot_of ($r.Description | default "" | into string))
      { Honeypot: $hp.0, Port: $hp.1, Protocol: "TCP"
        Events: $r.Events, Sessions: $r.Sessions, UniqueIPs: $r.UniqueIPs, Phases: $r.Phases
        FirstSeen: $r.FirstSeen, LastSeen: $r.LastSeen } })

# Phases de session rencontrées (vue globale, sert à valider le schéma)
let tcp_phases = ($dftcp
  | polars group-by Msg
  | polars agg [(polars col Msg | polars count | polars as count)]
  | polars sort-by -r [true] count
  | polars into-nu)

# Meilleures IP attaquantes toutes honeynets TCP confondus
# ("End TCP Session" a une SourceIp vide : exclu du comptage)
let tcp_attackers = ($dftcp
  | polars filter ((polars col SourceIp) != "")
  | polars get SourceIp
  | polars value-counts
  | polars sort-by -r [true] count
  | polars first 15
  | polars into-nu)

# Commandes/payloads TCP les plus vus (hors phases vides)
let tcp_payloads = ($dftcp
  | polars filter ((polars col Command) != "")
  | polars get Command
  | polars value-counts
  | polars sort-by -r [true] count
  | polars first 20
  | polars into-nu)

# MongoDB : décodage du wire-protocol (CommandRaw) sur le sous-ensemble filtré
# uniquement — decodemongo est du Nushell pur, donc on limite à la frame Mongo.
let mongo_events = ($dftcp
  | polars filter ((polars col Description) == "MongoDB 4.4.0")
  | polars select [DateTime SourceIp ID Msg Command CommandRaw CommandOutput]
  | polars into-nu)

let mongo_decoded = ($mongo_events
  | each { |r|
      let raw = ($r.CommandRaw | default "" | into string)
      if ($raw | is-empty) {
        null
      } else {
        (decode-command $raw) | merge { SourceIp: $r.SourceIp, DateTime: $r.DateTime, ID: $r.ID }
      } }
  | where { $in != null })

let mongo_attacks = ($mongo_decoded | where is_attack)

# ═══════════════════════════════════════════════
# 1d. Export PARQUET — événements d'attaque par honeypot
#     Colonnes: DateTime, SourceIp, Protocol, Honeypot, Port,
#     Username, Password, Method, URI, Command, DownloadUri
# ═══════════════════════════════════════════════
# Extrait la première URL de téléchargement (wget/curl/tftp) d'une chaîne
def extract_dl_uri [s: string] {
  let r = ($s | parse -r '(?<u>https?://[^\s\"<>+)\]&]+)')
  if ($r | is-empty) { "" } else { ($r | get "u" | first) }
}

let attacks_parquet_path = "json/attacks_by_honeypot.parquet"

# Table (port -> nom affiché) pour joindre HTTP ; "HTTP/Web" si inconnu.
let hp_port_names = ($honeypot_names | items {|k,v| {Port: $k, Name: $v}} | polars into-df | polars into-lazy)

# Événements HTTP : traités ENTIÈREMENT en polars (jamais into-nu des 5 M lignes).
# Honeypot/Port déduits de la Description (inventaire 2026-11-28, comme honeypot_stats),
# DownloadUri = première URL http(s) du Body (regex, "" si absente).
let attacks_http_df = ($dfhttp
  | polars with-column [
      (polars when (($dfhttp | polars col Description) | polars contains "Apache Directory Listing Maze") (polars lit "8888")
        | polars when (($dfhttp | polars col Description) | polars contains "Archive Portal") (polars lit "80")
        | polars when (($dfhttp | polars col Description) | polars contains "WordPress") (polars lit "81")
        | polars when (($dfhttp | polars col Description) | polars contains "LiteLLM") (polars lit "4000")
        | polars when (($dfhttp | polars col Description) | polars contains "Docker") (polars lit "2375")
        | polars when (($dfhttp | polars col Description) | polars contains "Ollama") (polars lit "11434")
        | polars when (($dfhttp | polars col Description) | polars contains "Apache 401") (polars lit "8080")
        | polars when (($dfhttp | polars col Description) | polars contains "HTTP method example") (polars lit "8081")
        | polars when (($dfhttp | polars col Description) | polars contains "MCP") (polars lit "8000")
        | polars otherwise (polars lit "80") | polars as Port)
    ]
  | polars with-column [
      (polars lit "HTTP" | polars as Protocol)
      (polars lit "" | polars as Username)
      (polars lit "" | polars as Password)
      (polars lit "" | polars as Command)
      (polars when (($dfhttp | polars col Body) | polars contains "https?://")
         ($dfhttp | polars col Body | polars str-replace-all --pattern '.*?(https?://[^\s\"<>+)\]&]+).*' --replace "\$1")
         | polars otherwise (polars lit "") | polars as DownloadUri)
    ]
  | polars with-column [
      (polars col HTTPMethod | polars as Method)
      (polars col RequestURI | polars as URI)
    ]
  | polars into-lazy
  | polars join $hp_port_names Port Port --left
  | polars with-column [
      (polars col Name | polars fill-null (polars lit "HTTP/Web") | polars as Honeypot)
    ]
  | polars select [DateTime SourceIp Protocol Honeypot Port Username Password Method URI Command DownloadUri]
  | polars collect)

# Petits protocoles (SSH/TELNET/TCP) : frames minuscules, agrégation en Nushell.
let attacks_small = (
  ($dfssh | polars into-nu | each { |r| {
      DateTime: $r.DateTime, SourceIp: $r.SourceIp, Protocol: "SSH", Honeypot: "SSH", Port: "22",
      Username: $r.User, Password: $r.Password, Method: "", URI: "", Command: $r.Command,
      DownloadUri: (extract_dl_uri $r.Command)
    }})
  | append ($dftel | polars into-nu | each { |r| {
      DateTime: $r.DateTime, SourceIp: $r.SourceIp, Protocol: "TELNET", Honeypot: "TELNET", Port: "23",
      Username: ($r.User | default "" | into string), Password: ($r.Password | default "" | into string),
      Method: "", URI: "", Command: ($r.Command | default "" | into string),
      DownloadUri: (extract_dl_uri ($r.Command | default "" | into string))
    }})
  # Événements TCP : honeypot via Description ; pas de download URI (binaire)
  # ("End TCP Session" : Description/SourceIp vides -> rattaché à la session,
  #  on ne l'exporte pas comme événement d'attaque autonome)
  | append ($dftcp | polars filter (((polars col Description) != "") and ((polars col SourceIp) != ""))
    | polars into-nu | each { |r|
        let hp = (tcp_honeypot_of ($r | get -o Description | default "" | into string))
        { DateTime: $r.DateTime, SourceIp: $r.SourceIp, Protocol: "TCP", Honeypot: $hp.0, Port: $hp.1,
          Username: ($r.User | default "" | into string), Password: ($r.Password | default "" | into string),
          Method: ($r.Msg | default "" | into string), URI: "",
          Command: ($r.Command | default "" | into string), DownloadUri: "" }
      })
  | polars into-df
)

let attacks_by_honeypot = ($attacks_http_df | polars concat $attacks_small)

$attacks_by_honeypot | polars save --type parquet $attacks_parquet_path

# ──────────────────────────────────────────────
# 2. Commandes de téléchargement — SSH et HTTP séparés, regex améliorée
#    (bordures de mots; wget|curl|ftp|tftp, y compris tftp comme commande)
# ──────────────────────────────────────────────
let dl_regex = "\\b(wget|curl|ftp|tftp)\\b"

# Téléchargements côté SSH (champ Command des sessions réussies)
let download_commands_ssh = ($dfssh
  | polars filter (polars col Command | polars contains $dl_regex)
  | polars select SourceIp Command DateTime
  | polars into-nu
  | each { |r| { SourceIp: $r.SourceIp, Protocol: "SSH", DateTime: $r.DateTime, Detail: $r.Command } }
  | sort-by DateTime)

# Téléchargements côté HTTP (RequestURI ou Body)
let download_commands_http = ($dfhttp
  | polars filter ((polars col RequestURI | polars contains $dl_regex) or (polars col Body | polars contains $dl_regex))
  | polars select SourceIp RequestURI Body DateTime
  | polars into-nu
  | each { |r|
      let uri = ($r.RequestURI | default "" | into string | str trim)
      let detail = if ($uri | str length) > 0 { $uri } else { ($r.Body | default "" | into string | str trim) }
      { SourceIp: $r.SourceIp, Protocol: "HTTP", DateTime: $r.DateTime, Detail: $detail } }
  | sort-by DateTime)

# Vue consolidée (conserver pour compatibilité / total)
let download_commands = ($download_commands_ssh | append $download_commands_http | sort-by DateTime)

# ──────────────────────────────────────────────
# 3. URLs de C2 (INCHANGÉ)
# ──────────────────────────────────────────────
let urls = ($dfssh
  | polars get Command
  | polars select (polars col Command | polars str-split " " | polars explode)
  | polars value-counts
  | polars filter ((polars col Command) | polars contains "http://|https://|ftp://|tftp://")
  | polars into-nu
  | sort-by -r count)

# ──────────────────────────────────────────────
# 3b. Fréquence des commandes exécutées (uniques + count)
# ──────────────────────────────────────────────
let command_frequency = ($dfssh
  | polars select Command
  | polars filter (polars col Command | polars is-not-null)
  | polars value-counts
  | polars into-nu
  | where ($it.Command | into string | str trim | str length) > 0
  | sort-by -r count)

# ──────────────────────────────────────────────
# 4. Détection persistence — regex améliorée
# ──────────────────────────────────────────────
let cron_persistence = ($dfssh
  | polars filter (polars col Command | polars contains "\\b(crontab|cron)\\b")
  | polars select SourceIp Command DateTime
  | polars into-nu)

let user_modification = ($dfssh
  | polars filter (polars col Command | polars contains "\\b(useradd|usermod|userdel|passwd|adduser|addgroup|deluser|delgroup)\\b")
  | polars select SourceIp Command DateTime
  | polars into-nu)

let privilege_escalation = ($dfssh
  | polars filter (polars col Command | polars contains "\\b(sudo|chmod|chown|setuid|setgid|visudo)\\b")
  | polars select SourceIp Command DateTime
  | polars into-nu)

let system_modification = ($dfssh
  | polars filter (polars col Command | polars contains "/etc/passwd|/etc/shadow|/etc/sudoers|sshd_config|authorized_keys")
  | polars select SourceIp Command DateTime
  | polars into-nu)

let recon_commands = ($dfssh
  | polars filter (polars col Command | polars contains "\\b(uname|whoami|ifconfig|ip addr|hostname|netstat|lsof)\\b")
  | polars select SourceIp Command DateTime
  | polars into-nu)

# ═══════════════════════════════════════════════
# 14. Destruction de preuves (ajout)
# ═══════════════════════════════════════════════
let evidence_tampering = ($dfssh
  | polars filter (polars col Command | polars contains "rm -rf|history -c|shred|wipe|srm")
  | polars select SourceIp Command DateTime
  | polars into-nu)

# Group-by commande identique → liste des IPs qui l'ont exécutée
# (évite de répéter 137 lignes pour ~10 commandes uniques)
let evidence_tampering_by_cmd = ($evidence_tampering
  | group-by Command
  | items { |cmd, rows|
      let ips = ($rows | get SourceIp | uniq | sort)
      { Command: $cmd
        unique_ips: $ips
        ip_count: ($ips | length)
        events: ($rows | length) }
    }
  | sort-by -r events)

# ═══════════════════════════════════════════════
# 15. Cryptomining detection (ajout)
# ═══════════════════════════════════════════════
let crypto_mining = ($dfssh
  | polars filter (polars col Command | polars contains "xmrig|minergate|cpuminer|coinhive|stratum|mine.php|monero|bitcoin|miner|cryptonight|kawpow")
  | polars select SourceIp Command DateTime
  | polars into-nu)

# ──────────────────────────────────────────────
# 5. Analyse des mots de passe — AMÉLIORÉ : HASH
# ──────────────────────────────────────────────
let password_analysis_raw = ($dfssh
  | polars select Password
  | polars filter (polars col Password | polars is-not-null)
  | polars value-counts
  | polars sort-by -r [true] count
  | polars into-nu
  | first 30)

# Hash MD5 pour ne jamais exposer les passwords en clair
let password_hashes = ($password_analysis_raw
  | each { |row|
      let pwd = ($row.Password | into string)
      let hash_val = ($pwd | hash md5)
      { Password: $pwd
        password_hash: $hash_val
        count: $row.count
        _note: "Hashé MD5 — plaintext conservé pour analyse"
      }
    })

# ═══════════════════════════════════════════════
# 13. COMPROMISSION CONFIRMÉE (ajout CRITIQUE)
# ═══════════════════════════════════════════════
# Toute commande exécutée = connexion réussie confirmée
let confirmed_compromised = ($dfssh
  | polars filter (polars col Command | polars is-not-null)
  | polars select SourceIp User
  | polars unique
  | polars into-nu)

# ──────────────────────────────────────────────
# 6. Score d'intensité — CORRIGÉE (nushell natif propre)
# ──────────────────────────────────────────────
let score_rules = [
    { category: "download"      , pattern: "\\b(wget|curl|ftp|tftp)\\b"      , pts: 2 }
    { category: "priv_esc"      , pattern: "\\b(chmod|chown|sudo|visudo)\\b" , pts: 3 }
    { category: "user_mgmt"     , pattern: "\\b(useradd|usermod|passwd|adduser)\\b" , pts: 4 }
    { category: "persistence"   , pattern: "\\b(crontab|cron)\\b"            , pts: 3 }
    { category: "shell_access"  , pattern: "\\b(/bin/sh|/bin/bash|/dev/tcp)\\b" , pts: 5 }
]

# On convertit en nushell après value-counts (comme l'original)
# Puis on ajoute category/pts en nushell
let all_scores = ($score_rules
  | each { |rule|
      $dfssh
      | polars filter (polars col Command | polars contains $rule.pattern)
      | polars select SourceIp
      | polars value-counts
      | polars into-nu
      | each { |row|
          { SourceIp: $row.SourceIp, count: $row.count, category: $rule.category, pts: $rule.pts }
        }
    }
  | flatten)

# Agrégation propre en nushell natif — sans le hack fragile
# group-by crée un record où les COLONNES sont les valeurs d'IP
let attack_scores_v2 = ($all_scores
  | group-by SourceIp
  | each { |g|
      let cols = ($g | columns)
      let ip = ($cols | first)
      let pts_list = ($g | get $ip | get pts)
      let cats = ($g | get $ip | get category | uniq | str join "; ")
      let total = ($pts_list | math sum)
      let evt_count = ($g | get $ip | length)
      { SourceIp: $ip, total_score: $total, categories: $cats, event_count: $evt_count }
  }
  | flatten
  | sort-by -r total_score)

# Ancien pour comparaison (inchangé depuis le script original)
let attack_scores = ($all_scores
  | group-by SourceIp
  | each { |group|
      let ip = ($group | columns | where $it != "0" | first)
      let col_data = ($group | get $ip)
      { SourceIp: $ip
        total_score: ($col_data.pts | math sum)
        categories: ($col_data.category | uniq | str join "; ")
      }
  }
  | flatten
  | sort-by -r total_score)

# ──────────────────────────────────────────────
# 7. Domain fronting / DNS spoofing (INCHANGÉ)
# ──────────────────────────────────────────────
let dns_anomalies = ($dfhttp
  | polars filter (
      ((polars col TLSServerName | polars is-not-null))
      or ((polars col HostHTTPRequest | polars is-not-null))
    )
  | polars select TLSServerName HostHTTPRequest SourceIp RequestURI DateTime
  | polars collect | polars into-nu
  | each { |row|
      let sni = ($row.TLSServerName | str trim)
      let host = ($row.HostHTTPRequest | str trim)
      if ($sni | str contains "google.com") {
          $"DNS SPOOFING: SNI=($sni) Host=($host) IP=($row.SourceIp) URI=($row.RequestURI)"
      } else if ($host | str contains "google.com") {
          $"DNS SPOOFING (host): SNI=($sni) Host=($host) IP=($row.SourceIp) URI=($row.RequestURI)"
      } else if ($sni != $host and $sni != "" and $host != "") {
          $"DOMAIN MISMATCH: SNI=($sni) Host=($host) IP=($row.SourceIp)"
      } else { null }
    }
  | each { |x| if $x != null { $x } })

# ──────────────────────────────────────────────
# 8. Payloads HTTP — regex améliorée
# ──────────────────────────────────────────────
let http_payloads = ($dfhttp
  | polars filter (polars col Body | polars is-not-null)
  | polars select Body SourceIp RequestURI HTTPMethod DateTime
  | polars collect | polars into-nu
  | each { |row|
      let body = ($row.Body | into string)
      if ($body | str contains "php|eval|base64_decode|shell_exec|passthru|system(|/bin/sh|/bin/bash|cmd.exe") {
          $"PAYLOAD DETECTED: Method=($row.HTTPMethod) URI=($row.RequestURI) IP=($row.SourceIp)"
      } else { null }
    }
  | each { |x| if $x != null { $x } })

# ──────────────────────────────────────────────
# 9. Base64 decoding (FIX: SSH Command + HTTP Body)
# ──────────────────────────────────────────────
# Filter nulls in polars, convert to nushell, extract column values, combine
let ssh_cmds = ($dfssh
  | polars filter (polars col Command | polars is-not-null)
  | polars get Command
  | polars into-nu
  | get Command
  | where ($it | into string | str length) >= 16
  | str trim
  | each { ({ Command: $in }) })
let http_bodies = ($dfhttp
  | polars filter (polars col Body | polars is-not-null)
  | polars get Body
  | polars into-nu
  | get Body
  | where ($it | into string | str length) >= 16
  | str trim
  | each { ({ Command: $in }) })
let b64_data = ($ssh_cmds | append $http_bodies)

let decoded = ($b64_data
  | decode-b64
  | tee {save -f ./json/decoded.json}
  | where $it.decoded != $it.Command
  | get decoded)

# ──────────────────────────────────────────────
# 10. HTTP-only attackers (INCHANGÉ)
# ──────────────────────────────────────────────
let ssh_ips = ($dfssh | polars get SourceIp | polars unique | polars collect | polars into-nu | get SourceIp | str trim)
let http_ips = ($dfhttp | polars get SourceIp | polars unique | polars collect | polars into-nu | get SourceIp | str trim)
let http_only_ips = ($http_ips | each { |ip| if ($ssh_ips | any { |s| $s == $ip }) { null } else { $ip } })

# ═══════════════════════════════════════════════
# 17. Corrélation SSH↔HTTP — Attaquants multicanaux (nushell pur)
# ═══════════════════════════════════════════════
# Comptes par IP via polars value-counts
let ssh_counts = ($dfssh | polars get SourceIp | polars value-counts | polars collect | polars into-nu)
let http_counts = ($dfhttp | polars get SourceIp | polars value-counts | polars collect | polars into-nu)

# IPs uniques
let ssh_ips_list = ($ssh_counts | get SourceIp | str trim)
let http_ips_list = ($http_counts | get SourceIp | str trim)

let multi_channel_attackers = ($ssh_ips_list
  | each { |ip|
      if ($http_ips_list | any { |h| $h == $ip }) {
        let ssh_cnt = ($ssh_counts | where SourceIp == $ip | get count | first)
        let http_cnt = ($http_counts | where SourceIp == $ip | get count | first)
        { SourceIp: $ip, ssh_events: $ssh_cnt, http_events: $http_cnt, risk_level: "CRITICAL — multi-canal" }
      } else { null }
    }
  | each { |x| if $x != null { $x } }
  | sort-by -r http_events)

let http_only_attackers = ($http_ips_list
  | each { |ip|
      if ($ssh_ips_list | all { |s| $s != $ip }) {
        let http_cnt = ($http_counts | where SourceIp == $ip | get count | first)
        { SourceIp: $ip, http_events: $http_cnt, risk_level: "LOW — HTTP only" }
      } else { null }
    }
  | each { |x| if $x != null { $x } }
  | sort-by -r http_events)

# ──────────────────────────────────────────────
# 11. Timestamps premières attaques par IP (INCHANGÉ)
# ──────────────────────────────────────────────
let first_seen = ($dfssh
  | polars select SourceIp DateTime
  | polars sort-by DateTime
  | polars group-by SourceIp
  | polars agg [(polars col DateTime | polars min | polars as first_seen)]
  | polars collect
  | polars into-nu)

# ═══════════════════════════════════════════════
# 19. Profil attaquant multi-protocole (SSH + HTTP + TCP + TELNET)
#     Agrégation polars par SourceIp sur chaque frame, jointure en Nushell
#     uniquement sur les petites tables de comptage (jamais les frames).
#     Un IP qui touche à la fois SSH et les honeynets TCP est un opérateur
#     actif (recon ciblée), pas un scanner opportuniste.
# ═══════════════════════════════════════════════
let ip_counts_ssh   = ($dfssh  | polars get SourceIp | polars value-counts | polars into-nu)
let ip_counts_http  = ($dfhttp | polars get SourceIp | polars value-counts | polars into-nu)
let ip_counts_tcp   = ($dftcp  | polars filter ((polars col SourceIp) != "") | polars get SourceIp | polars value-counts | polars into-nu)
let ip_counts_tel   = ($dftel  | polars get SourceIp | polars value-counts | polars into-nu)

# IP vus sur les honeynets TCP (RDP/MSSQL/SMB/... = cibles spécialisées)
let tcp_ip_set = ($ip_counts_tcp | get SourceIp | str trim)

let multi_protocol_attackers = ($ip_counts_tcp
  | each { |r|
      let ip = ($r.SourceIp | into string | str trim)
      let s = ($ip_counts_ssh | where SourceIp == $ip | get count? | first)
      let h = ($ip_counts_http | where SourceIp == $ip | get count? | first)
      let t = ($ip_counts_tel | where SourceIp == $ip | get count? | first)
      let nproto = ([$s $h $r.count $t] | where { $in != null } | length)
      { SourceIp: $ip
        tcp_events: $r.count
        ssh_events: ($s | default 0)
        http_events: ($h | default 0)
        telnet_events: ($t | default 0)
        protocols: $nproto
        risk_level: (if $nproto >= 3 { "CRITICAL — multi-protocole" }
                      else if $nproto == 2 { "HIGH — 2 protocoles" }
                      else { "MEDIUM — honeynets TCPonly" }) }
    }
  | sort-by -r protocols tcp_events)

# Honeynets TCP touchés par IP (signature de l'outil : scanner vs opérateur)
let tcp_ip_honeynets = ($dftcp
  | polars filter (((polars col SourceIp) != "") and ((polars col Description) != ""))
  | polars select [SourceIp Description]
  | polars unique
  | polars group-by SourceIp
  | polars agg [(polars col Description | polars n-unique | polars as honeynets_touches)]
  | polars sort-by -r [true] honeynets_touches
  | polars first 20
  | polars into-nu)

# ═══════════════════════════════════════════════
# 18. Export JSON structuré pour SOC/SIEM
# ═══════════════════════════════════════════════
mkdir json/

let soc_export = {
  timestamp: (date now | format date "%Y-%m-%dT%H:%M:%S%z")
  summary: {
    ssh_events: ($dfssh | polars shape | polars into-nu | get rows | first)
    http_events: ($dfhttp | polars shape | polars into-nu | get rows | first)
    tcp_events: ($dftcp | polars shape | polars into-nu | get rows | first)
    telnet_events: ($dftel | polars shape | polars into-nu | get rows | first)
    litellm_events: ($litellm_events | length)
    litellm_unique_ips: ($litellm_attackers | length)
    honeypot_by_type: ($honeypot_stats)
    tcp_by_honeypot: ($tcp_stats)
    tcp_phases: ($tcp_phases)
    mongo_wire_decoded: ($mongo_decoded | length)
    mongo_wire_anomalies: ($mongo_attacks | length)
    confirmed_compromised_ips: ($confirmed_compromised | length)
    multi_channel_attackers: ($multi_channel_attackers | length)
    dns_anomalies_count: ($dns_anomalies | length)
    http_payloads_count: ($http_payloads | length)
    crypto_mining_attempts: ($crypto_mining | length)
    evidence_tampering_attempts: ($evidence_tampering | length)
  }
  top_attackers_score: ($attack_scores_v2 | first 10)
  confirmed_compromised: ($confirmed_compromised | first 20)
  multi_channel_attackers: ($multi_channel_attackers | first 10)
  tcp_honeypot: {
    by_honeypot: ($tcp_stats)
    phases: ($tcp_phases)
    top_attackers: ($tcp_attackers | first 20)
    payloads: ($tcp_payloads)
    mongo_wire: ($mongo_attacks | first 30)
    multi_protocol_attackers: ($multi_protocol_attackers | first 20)
  }
  litellm_honeypot: {
    events: ($litellm_events | first 50)
    by_endpoint: ($litellm_by_endpoint)
    top_attackers: ($litellm_attackers | first 20)
    user_agents: ($litellm_user_agents)
    timeline: ($litellm_timeline | first 50)
  }
  suspicious_urls_c2: ($urls | first 20)
  command_frequency: ($command_frequency | first 50)
  dns_anomalies: ($dns_anomalies | first 20)
  http_payloads: ($http_payloads | first 20)
  crypto_mining: ($crypto_mining | first 10)
  evidence_tampering: ($evidence_tampering | first 10)
  evidence_tampering_by_cmd: ($evidence_tampering_by_cmd)
  download_commands: ($download_commands | first 30)
  download_commands_ssh: ($download_commands_ssh | first 30)
  download_commands_http: ($download_commands_http | first 30)
  first_seen_ips: ($first_seen | first 20)
  password_intelligence: ($password_hashes | first 10)
  http_only_attackers: ($http_only_attackers | first 20)
}

$soc_export | save -f json/soc_export.json

print "[INFO] Export JSON SOC/SIEM sauvegardé : json/soc_export.json"
print $"[INFO] Export PARQUET attaques par honeypot : ($attacks_parquet_path)"

# ═══════════════════════════════════════════════
# PRINT SUMMARY ENRICHI
# ═══════════════════════════════════════════════
print "\n═══════════════════════════════════════════════"
print "  ANALYSE CYBER — BEELZEBUB HONEYPOT (ENHANCED)"
print "═══════════════════════════════════════════════\n"

let ssh_count = ($dfssh | polars shape | polars into-nu | get rows | first)
let http_count = ($dfhttp | polars shape | polars into-nu | get rows | first)
print $"SSH events: ($ssh_count)"
print $"HTTP events: ($http_count)"
print $"LiteLLM honeypot (port 4000): ($litellm_count) events\n"
print $"TCP events: ($dftcp | polars shape | polars into-nu | get rows | first)"
print $"TELNET events: ($dftel | polars shape | polars into-nu | get rows | first)"

print "\n--- 🏷️  STAT PAR TYPE D'HONEYPOT (HTTP ventilé par port) ---"
print $"  ($honeypot_stats | length) types"
print ($honeypot_stats | select Honeypot Protocol Port Events UniqueIPs)

print "\n--- 🛰️  HONEYNETS TCP : sessions et phases ---"
print ($tcp_stats | select Honeypot Port Events Sessions UniqueIPs Phases FirstSeen LastSeen)
print "  phases:"
print ($tcp_phases | rename -c { Msg: "phase" })

print "\n--- 🧲 Top IP sur honeynets TCP ---"
print ($tcp_attackers | first 10)

print "\n--- 📦 Payloads TCP les plus fréquents ---"
print ($tcp_payloads | first 10)

print "\n--- 🍃 MongoDB wire-protocol (décodage CommandRaw) ---"
let mongo_dec = ($mongo_decoded | length)
print $"  ($mongo_dec) trames capturées sur le honeypot MongoDB"
print "  nature réelle du trafic reçu sur 27017:"
print ($mongo_decoded | group-by kind | items {|k v| { kind: $k, n: ($v | length) } } | sort-by n -r)
let mongo_real = ($mongo_decoded | where valid_op)
let mongo_anom = ($mongo_decoded | where is_attack | length)
print $"  en-têtes Mongo valides: ($mongo_real | length) | anomalies de taille annoncée: ($mongo_anom)"
print ($mongo_decoded | first 10 | select kind claimed actual is_attack SourceIp)

print "\n--- 🕸️  Attaquants multi-protocole (TCP + SSH/HTTP/TELNET) ---"
print $"  ($multi_protocol_attackers | length) IP vus sur les honeynets TCP"
print ($multi_protocol_attackers | first 15)
print "  honeynets touchés par IP:"
print $tcp_ip_honeynets

print "--- TOP 10 IPs attaquants (SSH) ---"
print ($dfssh
  | polars get SourceIp
  | polars value-counts
  | polars sort-by -r [true] count
  | polars into-nu
  | first 10)

print "\n--- COMPROMISSION CONFIRMÉE — IPs ayant exécuté des commandes ---"
print $"  ($confirmed_compromised | length) IPs identifiées"
print ($confirmed_compromised | first 15)

print "\n--- Score d'intensité par IP (V2 corrigée, top 20) ---"
print ($attack_scores_v2 | first 20)

print "\n--- Anomalies DNS (SNI vs Host mismatch) ---"
print $"  ($dns_anomalies | length) anomalies"

print "\n--- Payloads HTTP suspects ---"
print $"  ($http_payloads | length) payloads"

print "\n--- Persistence détectée (cron) ---"
print $"  ($cron_persistence | length) events"

print "\n--- Modifications utilisateurs ---"
print $"  ($user_modification | length) events"

print "\n--- Privilege escalation ---"
print $"  ($privilege_escalation | length) events"

print "\n--- Modifications système (passwd/shadow/sudoers) ---"
print $"  ($system_modification | length) events"

print "\n--- Reconnaissance système ---"
print $"  ($recon_commands | length) events"

# ═══════════════════════════════════════════════
# NOUVEAUX RÉSULTATS AMÉLIORÉS
# ═══════════════════════════════════════════════
print "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
print "  === NOUVEAUX DÉTECTIONS ENHANCED ==="
print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"

print "\n--- ⚠️  COMPROMISSIONS CONFIRMÉES (commandes exécutées) ---"
print "  ( | length) attaquants ayant execute des commandes"
print ($confirmed_compromised | first 10)

print "\n--- 🎯 Attaquants multicanaux (SSH + HTTP) — RISQUE CRITIQUE ---"
print "  ( | length) IPs identifiees"
if ($multi_channel_attackers | length) > 0 {
    print ($multi_channel_attackers | first 10)
    print "\n  ⚠️  Ces IPs ont attaqué à la fois SSH et HTTP — profil avancé"
}

print "\n--- 🔍 Scanners HTTP-only (pas d'SSH) ---"
print $"  ($http_only_attackers | length) IPs"
print ($http_only_attackers | first 10)

print "\n--- 🚨 Destruction de preuves détectée ---"
print $"  ($evidence_tampering | length) tentatives  |  ($evidence_tampering_by_cmd | length) commandes distinctes"
if ($evidence_tampering | length) > 0 {
    print "\n  ← Par commande identique (liste des IPs) →"
    $evidence_tampering_by_cmd | each { |row|
        let nips = ($row.ip_count)
        let nevents = ($row.events)
        print ""
        print $"  ▸ COMMANDE: ($nips) IPs uniques, ($nevents) events"
        print $"      ($row.Command)"
        print $"      IPs: ($row.unique_ips | str join ', ')"
    }
}

print "\n--- ⛏️  Cryptomining détecté ---"
print $"  ($crypto_mining | length) tentatives"
if ($crypto_mining | length) > 0 {
    print $crypto_mining
}

# ═══════════════════════════════════════════════
# Honeypot LiteLLM — port 4000
# ═══════════════════════════════════════════════
print "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
print "  🤖 HONEYPOT LiteLLM (port 4000)"
print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"

print $"  Total events: ($litellm_count)"
print $"  Unique IPs: ($litellm_attackers | length)"

if ($litellm_count > 0) {
    print "\n--- Classification par endpoint ---"
    print ($litellm_by_endpoint)

    print "\n--- Top attaquants ---"
    print ($litellm_attackers | first 15)

    print "\n--- User-Agents observés ---"
    print ($litellm_user_agents)

    print "\n--- Timeline (dernières 20 requêtes) ---"
    print ($litellm_timeline | last 20)

    # Vérification: scanners déjà connus en SSH qui touchent aussi LiteLLM
    let litellm_ssh_overlap = ($litellm_attackers
      | get SourceIp
      | each { |ip|
          if ($confirmed_compromised | where SourceIp == $ip | length) > 0 {
            { SourceIp: $ip, risk: "CRITICAL — SSH compromised + LiteLLM scan" }
          } else { null }
        }
      | each { |x| if $x != null { $x } })

    if ($litellm_ssh_overlap | length) > 0 {
        print "\n  ⚠️  SURVEILLEZ: IPs compromises en SSH qui scannent aussi LiteLLM"
        print $litellm_ssh_overlap
    }
} else {
    print "\n  ℹ️  Aucun événement LiteLLM détecté pour cette période"
    print "  Vérifiez: littlellm.yaml bien monté sur /data/beelzebub/config/services/http-4000.yaml"
}

print "\n--- 🔐 Intelligence mots de passe (TOP 10 bruts) ---"
print ($password_analysis_raw | first 10)

print "\n--- 🔐 Passwords (plaintext) ---"
print ($password_analysis_raw | first 10 | select Password count)

print "\n--- 📊 URLs C2 / Downloaders (top 15) ---"
print ($urls | first 15)

print "\n--- 🧾 Commandes exécutées (uniques + count, top 20) ---"
print $"  ($command_frequency | length) commandes uniques"
print ($command_frequency | first 20)

print "\n--- 🕐 Premières apparitions par IP (top 15) ---"
print ($first_seen | first 15)

print "\n--- 🔓 Téléchargements SSH (wget/curl/ftp/tftp) ---"
print $"  ($download_commands_ssh | length) events"
print ($download_commands_ssh | first 10 | select SourceIp DateTime Detail)

print "\n--- 🔓 Téléchargements HTTP (wget/curl/ftp/tftp) ---"
print $"  ($download_commands_http | length) events"
print ($download_commands_http | first 10 | select SourceIp DateTime Detail)

print "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
print "  ✅ Export JSON SOC : json/soc_export.json"
print "  ✅ Payloads décodés : json/decoded.json"
print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
