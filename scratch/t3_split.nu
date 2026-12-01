use /home/pouchou/Nextcloud/dev/dev_nushell/nubeelzebub/decodemongo.nu *
let union = [DateTime SourceIp RemoteAddr Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName]
let f = "log/beelzebub.json"
let all = (polars open $f -t ndjson --infer-schema 5000
  | polars get event | polars unnest event
  | polars select $union
  | polars collect)
print $"ALL rows=$($all | polars shape | get rows-0)"
print "--- split SSH ---"
let ssh = ($all | polars filter ((polars col Protocol) == "SSH") | polars select [User Password DateTime RemoteAddr Protocol Command SourceIp ID Msg Handler Description])
print $"ssh rows=$($ssh | polars shape | get rows-0)"
print "--- split HTTP ---"
let http = ($all | polars filter ((polars col Protocol) == "HTTP") | polars select [DateTime RemoteAddr Protocol SourceIp Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName Description ID Msg Handler])
print $"http rows=$($http | polars shape | get rows-0)"
print "--- split TCP ---"
let tcp = ($all | polars filter ((polars col Protocol) == "TCP") | polars select [DateTime SourceIp Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password])
print $"tcp rows=$($tcp | polars shape | get rows-0)"
print "--- split TELNET ---"
let tel = ($all | polars filter ((polars col Protocol) == "TELNET") | polars select [DateTime SourceIp Protocol ID Msg Handler Description User Password Command Status])
print $"tel rows=$($tel | polars shape | get rows-0)"
