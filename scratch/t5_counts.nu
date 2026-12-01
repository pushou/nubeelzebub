let filelist = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"
def proc [path: string] {
  let base = (polars open $path -t ndjson --infer-schema 5000 | polars get event | polars unnest event)
  let cols: list<string> = ($base | polars columns)
  let b = (if ("CommandRaw" in $cols) { $base } else { $base | polars with-column [(polars lit "" | polars as CommandRaw)] })
  let all = ($b | polars select [DateTime SourceIp Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName] | polars collect)
  {ssh: ($all | polars filter ((polars col Protocol) == "SSH")), http: ($all | polars filter ((polars col Protocol) == "HTTP")), tcp: ($all | polars filter ((polars col Protocol) == "TCP")), tel: ($all | polars filter ((polars col Protocol) == "TELNET"))}
}
# Compter via value-counts sur Protocol (rapide, pas de shape)
let rec = ($filelist | each { proc $in } | reduce {|it,acc|
  {ssh: ($it.ssh | polars concat $acc.ssh), http: ($it.http | polars concat $acc.http), tcp: ($it.tcp | polars concat $acc.tcp), tel: ($it.tel | polars concat $acc.tel)}
} )
def cnt [df] { $df | polars get SourceIp | polars count | polars collect | get count | first }
print $"SSH = $(cnt $rec.ssh)"
print $"HTTP = $(cnt $rec.http)"
print $"TCP = $(cnt $rec.tcp)"
print $"TEL = $(cnt $rec.tel)"
