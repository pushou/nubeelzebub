# Prototype : honeypot_stats en polars (group-by, jamais matérialisé en nushell)

# Charge un seul gros fichier en lazy et ne garde que les colonnes utiles
let file = 'log/beelzebub.json.1.gz'
let df = (open $file | polars into-df | polars lazy | polars select [(polars col Protocol) (polars col Description) (polars col SourceIp) (polars col HostHTTPRequest) (polars col DateTime)])

let port = (
  polars when (($df | polars col Description) | polars str-contains "Apache Directory Listing Maze") (polars lit "8888")
  | polars when (($df | polars col Description) | polars str-contains "Archive Portal") (polars lit "80")
  | polars when (($df | polars col Description) | polars str-contains "WordPress") (polars lit "81")
  | polars when (($df | polars col Description) | polars str-contains "LiteLLM") (polars lit "4000")
  | polars when (($df | polars col Description) | polars str-contains "Docker") (polars lit "2375")
  | polars when (($df | polars col Description) | polars str-contains "Ollama") (polars lit "11434")
  | polars when (($df | polars col Description) | polars str-contains "Apache 401") (polars lit "8080")
  | polars when (($df | polars col Description) | polars str-contains "HTTP method example") (polars lit "8081")
  | polars when (($df | polars col Description) | polars str-contains "MCP") (polars lit "8000")
  | polars otherwise (polars lit "80")
  | polars as Port
)

let a = ($df | polars with-column [$port] | polars select [(polars col Port) (polars col SourceIp)] | polars collect)
print "collect OK"
let g = ($a | polars group-by [Port]
  | polars agg [
      (polars col SourceIp | polars count | polars as Events)
      (polars col SourceIp | polars n-unique | polars as UniqueIPs)
    ]
  | polars sort-by -r [true] Events
  | polars into-nu)
$g
print $"(ansi yellow)Total events HTTP:(ansi reset) ($g | math sum Events)"
