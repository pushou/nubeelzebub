use /home/pouchou/Nextcloud/dev/dev_nushell/nubeelzebub/decodemongo.nu *
let http = (polars open "log/beelzebub.json" -t ndjson --infer-schema 5000
  | polars get event | polars unnest event
  | polars filter ((polars col Protocol) == "HTTP")
  | polars select [DateTime RemoteAddr Protocol SourceIp Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName Description ID Msg Handler]
  | polars unique --subset [ID Protocol Msg Handler DateTime]
  | polars collect)
print $"HTTP rows=$($http | polars shape | get rows-0)"
let t0 = (date now | into int)
let ra = ($http | polars into-nu)
print $"into-nu 1.68M rows: $((date now | into int) - $t0) ms, rows=$(($ra | length))"
