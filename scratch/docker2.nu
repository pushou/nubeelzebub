# Docker API (HTTP on port 2375/2376) + general HTTP breakdown
let files = (ls log/beelzebub.json.*.gz | get name)
let dfhttp = $files
  | each {|f| polars open $f -t ndjson --infer-schema 5000
      | try { polars get event | polars unnest event
              | polars filter ((polars col Protocol) == "HTTP")
              | polars select [HTTPMethod RequestURI SourceIp UserAgent RemoteAddr Description] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect

let rows = ($dfhttp | polars into-nu)
print $"HTTP_TOTAL ($rows | length)"
print $"HTTP_UNIQUE_IPS ($rows | get SourceIp | uniq | length)"

# Distinguish Docker API: URI starts with /v1/ or is /containers, /info, /images, /version, /exec
let docker = ($rows | where {|r|
    let u = ($r.RequestURI | into string)
    ($u | str starts-with "/v") or ($u | str contains "/containers") or ($u == "/info") or ($u == "/version") or ($u == "/images") or ($u | str starts-with "/exec") or ($u | str starts-with "/networks") or ($u | str starts-with "/volumes")
})
print $"DOCKER_API_EVENTS ($docker | length)"
print $"DOCKER_API_IPS ($docker | get SourceIp | uniq | length)"
print "DOCKER_TOP_IPS"
print ($docker | get SourceIp | uniq --count | sort-by -r count | first 12 | to json)
print "DOCKER_TOP_URIS"
print ($docker | get RequestURI | uniq --count | sort-by -r count | first 12 | to json)
print "DOCKER_TOP_METHODS"
print ($docker | get HTTPMethod | uniq --count | sort-by -r count | to json)
