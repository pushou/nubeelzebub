# docker-attacks.nu - Analyse des attaques Docker API Beelzebub
# Hybride : Polars pour chargement/filtrage, Nushell natif pour l'agrégation

# ═══════════════════════════════════════════════
# 1. Chargement + filtrage dans Polars
# ═══════════════════════════════════════════════
print "📦 Chargement des données HTTP..."

let filelist = ls log/beelzebub.json.*.gz
let df_http = $filelist
    | each { |f| polars open $f.name -t ndjson --infer-schema 5000
        | polars get event
        | polars unnest event
        | polars filter ((polars col Protocol) == 'HTTP')
        | polars select [DateTime RemoteAddr Protocol SourceIp UserAgent HostHTTPRequest Body HTTPMethod RequestURI] }
    | reduce { |it, acc| $it | polars concat $acc }
    | polars collect

let http_total = ($df_http | polars into-nu | length)
print $"✅ Chargé: ($http_total) événements HTTP"

# Filtrage Docker dans Polars
print "\n🔍 Filtrage événements Docker..."
let patterns = "docker|containers/|images/|volumes/|exec/|v1[.]|/start|/stop|/restart"

let df_docker = ($df_http
    | polars filter (
        (polars col RequestURI | polars contains $patterns) or
        (polars col UserAgent | polars contains "Docker-Client"))
    | polars into-nu)

let docker_count = ($df_docker | length)
print $"✅ ($docker_count) événements Docker"

# ═══════════════════════════════════════════════
# 2. Top 10 IPs sources
# ═══════════════════════════════════════════════
print "\n🌐 Top 10 IPs sources:"
($df_docker
    | where { |r| $r.SourceIp != null }
    | group-by SourceIp
    | each { |g|
        let ip = ($g | columns | where $it != "count" | first)
        { SourceIp: $ip, count: ($g | get $ip | length) }
      }
    | flatten
    | sort-by -r count
    | first 10
    | each { |r| $"  • ($r.SourceIp): ($r.count)" }
    | str join "\n") | print

# ═══════════════════════════════════════════════
# 3. Top 10 containers ciblés
# ═══════════════════════════════════════════════
print "\n📦 Top 10 containers ciblés:"
($df_docker
    | where RequestURI != null
    | where { |r| ($r.RequestURI | str contains "/containers/") }
    | each { |r| { container: ($r.RequestURI | str replace -a '\/containers\/[a-f0-9]+' '/containers/{ID}') } }
    | group-by container
    | each { |g|
        let key = ($g | columns | where $it != "count" | first)
        { container: $key, count: ($g | get $key | length) }
      }
    | flatten
    | sort-by -r count
    | first 10
    | each { |r| $"  • ($r.container): ($r.count)" }
    | str join "\n") | print

# ═══════════════════════════════════════════════
# 4. Méthodes HTTP
# ═══════════════════════════════════════════════
print "\n🔧 Méthodes HTTP:"
($df_docker
    | where HTTPMethod != null
    | group-by HTTPMethod
    | each { |g|
        let key = ($g | columns | where $it != "count" | first)
        { HTTPMethod: $key, count: ($g | get $key | length) }
      }
    | flatten
    | sort-by -r count
    | each { |r| $"  • ($r.HTTPMethod): ($r.count)" }
    | str join "\n") | print

# ═══════════════════════════════════════════════
# 5. User-Agents Docker-Client
# ═══════════════════════════════════════════════
print "\n🐳 Docker-Client versions:"
($df_docker
    | where UserAgent != null
    | where { |r| ($r.UserAgent | str contains "Docker-Client") }
    | group-by UserAgent
    | each { |g|
        let key = ($g | columns | where $it != "count" | first)
        { UserAgent: $key, count: ($g | get $key | length) }
      }
    | flatten
    | sort-by -r count
    | each { |r| $"  • ($r.UserAgent): ($r.count)" }
    | str join "\n") | print

# ═══════════════════════════════════════════════
# 6. Top 15 endpoints normalisés
# ═══════════════════════════════════════════════
print "\n📊 Top 15 endpoints:"
($df_docker
    | where RequestURI != null
    | each { |r| { endpoint: ($r.RequestURI | str replace -a '\/[a-f0-9]+' '/{ID}' | str replace -a '\/v[0-9.]+' '/{VERSION}') } }
    | group-by endpoint
    | each { |g|
        let key = ($g | columns | where $it != "count" | first)
        { endpoint: $key, count: ($g | get $key | length) }
      }
    | flatten
    | sort-by -r count
    | first 15
    | each { |r| $"  • ($r.endpoint): ($r.count)" }
    | str join "\n") | print

# ═══════════════════════════════════════════════
# 7. IPs multi-étapes
# ═══════════════════════════════════════════════
print "\n🔗 IPs multi-étapes:"
($df_docker
    | where { |r| ($r.SourceIp != null) and ($r.HTTPMethod != null) }
    | group-by SourceIp
    | each { |g|
        let ip = ($g | columns | where $it != "count" | first)
        let rows = ($g | get $ip)
        { SourceIp: $ip
          methods: ($rows.HTTPMethod | uniq | length)
          endpoints: ($rows.RequestURI | uniq | length)
          total: ($rows | length) }
      }
    | flatten
    | where { |r| ($r.methods > 2) or ($r.endpoints > 5) }
    | sort-by -r total
    | first 10
    | each { |r| $"  • ($r.SourceIp): ($r.methods) methods, ($r.endpoints) endpoints, ($r.total) total" }
    | str join "\n") | print

# ═══════════════════════════════════════════════
# 8. Répartition temporelle par heure UTC
# ═══════════════════════════════════════════════
print "\n📅 Répartition par heure UTC:"
($df_docker
    | where DateTime != null
    | each { |r| { hour: ($r.DateTime | str replace -a 'T' ' ' | str substring 0..13) } }
    | group-by hour
    | each { |g|
        let key = ($g | columns | where $it != "count" | first)
        { hour: $key, count: ($g | get $key | length) }
      }
    | flatten
    | sort-by hour
    | each { |r| $"  • ($r.hour): ($r.count)" }
    | str join "\n") | print

# ═══════════════════════════════════════════════
# Synthèse
# ═══════════════════════════════════════════════
print "\n═══════════════════════════════════════"
print "📋 SYNTHÈSE ATTAQUES DOCKER API"
print "═══════════════════════════════════════"
print $"Total HTTP: ($http_total)"
print $"Docker: ($docker_count)"
if $http_total > 0 {
    let pct = (($docker_count * 100) / $http_total | math round -p 2)
    print $"Pourcentage: ($pct)%"
}
print "\nStratégies détectées:"
print "  • API Docker non authentifiée (port 2375)"
print "  • Manipulation containers (start/stop/restart)"
print "  • Récupération données (archive/inspect)"
print "  • Persistance via exec"
print "\nRecommandations:"
print "  1. Fermer le port 2375 au réseau local"
print "  2. Activer TLS (port 2376)"
print "  3. Authentifier l'API Docker"
print "  4. Surveiller les requêtes suspectes"
print "  5. Segmenter le réseau Docker"
print "═══════════════════════════════════════"