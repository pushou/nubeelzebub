use /home/pouchou/Nextcloud/dev/dev_nushell/nubeelzebub/decodemongo.nu *
let union = [DateTime SourceIp RemoteAddr Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName]
let f = "log/beelzebub.json"
let all = (polars open $f -t ndjson --infer-schema 5000
  | polars get event | polars unnest event
  | polars select $union
  | polars collect)
print ($all | polars shape)
let ssh = ($all | polars filter ((polars col Protocol) == "SSH") | polars select [User Password DateTime RemoteAddr Protocol Command SourceIp ID Msg Handler Description])
let http = ($all | polars filter ((polars col Protocol) == "HTTP") | polars select [DateTime RemoteAddr Protocol SourceIp Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName Description ID Msg Handler])
print ($ssh | polars shape)
print ($http | polars shape)
