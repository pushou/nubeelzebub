let filelist = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"
let union = [DateTime SourceIp RemoteAddr Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName]

def proc [path: string] {
  let base = (polars open $path -t ndjson --infer-schema 5000
    | polars get event | polars unnest event)
  let cols: list<string> = ($base | polars columns)
  let b = (if ("CommandRaw" in $cols) { $base | polars select $union }
           else { $base | polars with-column [(polars lit "" | polars as CommandRaw)] | polars select $union })
  let all = ($b | polars collect)
  {
    ssh: ($all | polars filter ((polars col Protocol) == "SSH") | polars select [User Password DateTime RemoteAddr Protocol Command SourceIp ID Msg Handler Description])
    http: ($all | polars filter ((polars col Protocol) == "HTTP") | polars select [DateTime RemoteAddr Protocol SourceIp Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName Description ID Msg Handler])
    tcp: ($all | polars filter ((polars col Protocol) == "TCP") | polars select [DateTime SourceIp Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password])
    tel: ($all | polars filter ((polars col Protocol) == "TELNET") | polars select [DateTime SourceIp Protocol ID Msg Handler Description User Password Command Status])
  }
}

let t0 = (date now | into int)
let rec = ($filelist | each { proc $in } | reduce {|it, acc|
  {
    ssh: ($it.ssh | polars concat $acc.ssh)
    http: ($it.http | polars concat $acc.http)
    tcp: ($it.tcp | polars concat $acc.tcp)
    tel: ($it.tel | polars concat $acc.tel)
  }
} )
let t1 = (date now | into int)
print $"ALL_FILES_MS=$($t1 - $t0)"
