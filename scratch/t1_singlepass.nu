use decodemongo.nu *
let union = [DateTime SourceIp RemoteAddr Protocol ID Msg Handler Description Command CommandRaw CommandOutput Status User Password Headers Cookies UserAgent HostHTTPRequest Body HTTPMethod RequestURI TLSServerName]
let f = "log/beelzebub.json"
/usr/bin/time -v nu /dev/stdin <<'NUE'
