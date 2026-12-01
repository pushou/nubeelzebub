let filelist = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"
def proc [path: string] {
  let base = (polars open $path -t ndjson --infer-schema 5000 | polars get event | polars unnest event)
  let cols: list<string> = ($base | polars columns)
  let b = (if ("CommandRaw" in $cols) { $base } else { $base | polars with-column [(polars lit "" | polars as CommandRaw)] })
  let all = ($b | polars select [DateTime SourceIp RemoteAddr Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName] | polars collect)
  {ssh: ($all | polars filter ((polars col Protocol) == "SSH") | polars select [User Password DateTime RemoteAddr Protocol Command SourceIp ID Msg Handler Description]),
   http: ($all | polars filter ((polars col Protocol) == "HTTP") | polars select [DateTime RemoteAddr Protocol SourceIp Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName Description ID Msg Handler]),
   tcp: ($all | polars filter ((polars col Protocol) == "TCP") | polars select [DateTime SourceIp Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password]),
   tel: ($all | polars filter ((polars col Protocol) == "TELNET") | polars select [DateTime SourceIp Protocol ID Msg Handler Description User Password Command Status])}
}
def nrows [df] { $df | polars shape | polars into-nu | get rows | first }
let rec = ($filelist | each { proc $in } | reduce {|it,acc|
  {ssh: ($it.ssh | polars concat $acc.ssh), http: ($it.http | polars concat $acc.http), tcp: ($it.tcp | polars concat $acc.tcp), tel: ($it.tel | polars concat $acc.tel)}
})
# dédup comme le script d'origine
let ssh = ($rec.ssh | polars unique --subset [ID Protocol Msg Handler DateTime] | polars collect)
let http = ($rec.http | polars unique --subset [ID Protocol Msg Handler DateTime] | polars collect)
let tcp = ($rec.tcp | polars unique --subset [DateTime SourceIp Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password] | polars collect)
let tel = ($rec.tel | polars unique --subset [ID Protocol Msg Handler DateTime] | polars collect)
print $"SSH dedup = $(nrows $ssh)"
print $"HTTP dedup = $(nrows $http)"
print $"TCP dedup = $(nrows $tcp)"
print $"TEL dedup = $(nrows $tel)"
