def http_port_of [r] {
  let d = ($r | get -o Description | default "" | into string)
  if ($d | str contains "Apache Directory Listing Maze") { "8888" }
  else if ($d | str contains "Archive Portal") { "80" }
  else if ($d | str contains "WordPress") { "81" }
  else if ($d | str contains "LiteLLM") { "4000" }
  else if ($d | str contains "Docker") { "2375" }
  else if ($d | str contains "Ollama") { "11434" }
  else if ($d | str contains "Apache 401") { "8080" }
  else if ($d | str contains "HTTP method example") { "8081" }
  else if ($d | str contains "MCP") { "8000" }
  else {
    let hst = ($r | get -o HostHTTPRequest | default "" | into string | str trim)
    if ($hst | str contains ":") { ($hst | split row ":" | last | str trim) } else { "80" }
  }
}
let http = (polars open "log/beelzebub.json" -t ndjson --infer-schema 5000
  | polars get event | polars unnest event
  | polars filter ((polars col Protocol) == "HTTP")
  | polars select [SourceIp DateTime Description HostHTTPRequest]
  | polars collect)
let t0 = (date now | into int)
let ra = ($http | polars into-nu | each { |r| { Port: (http_port_of $r), Ip: $r.SourceIp } })
let t1 = (date now | into int)
print $"EACH_PORT_MS=$($t1 - $t0)  n=$(($ra | length))"
