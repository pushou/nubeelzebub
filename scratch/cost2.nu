let filelist = ["log/beelzebub.json"]
let t0 = (date now | into int)
let http = ($filelist | each {|f|
    polars open $f -t ndjson --infer-schema 5000
    | polars get event | polars unnest event
    | polars filter ((polars col Protocol) == "HTTP")
    | polars select [DateTime RemoteAddr Protocol SourceIp Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName Description ID Msg Handler]
    | polars unique --subset [ID Protocol Msg Handler DateTime]
    | polars collect
  } | reduce {|it,acc| $it | polars concat $acc})
let t1 = (date now | into int)
print $"LOAD_HTTP_MS=$($t1 - $t0)"
let t2 = (date now | into int)
let ra = ($http | polars into-nu)
let t3 = (date now | into int)
print $"INTONU_MS=$($t3 - $t2)  ROWS=$($ra | length)"
