# HTTP endpoint breakdown: WordPress, common vuln paths, top URIs
let files = (ls log/beelzebub.json.*.gz | get name)
let dfhttp = $files
  | each {|f| polars open $f -t ndjson --infer-schema 5000
      | try { polars get event | polars unnest event
              | polars filter ((polars col Protocol) == "HTTP")
              | polars select [HTTPMethod RequestURI SourceIp UserAgent] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect

let rows = ($dfhttp | polars into-nu)
print $"HTTP_TOTAL ($rows | length)"

print "TOP_25_URIS"
print ($rows | get RequestURI | uniq --count | sort-by -r count | first 25 | to json)

# WordPress-related
let wp = ($rows | where {|r| ($r.RequestURI | into string | str contains "wp-") or ($r.RequestURI | into string | str contains "xmlrpc") or ($r.RequestURI | into string | str contains "wp-login") })
print $"WORDPRESS_EVENTS ($wp | length)"
print $"WORDPRESS_IPS ($wp | get SourceIp | uniq | length)"
print "WP_TOP_URIS"
print ($wp | get RequestURI | uniq --count | sort-by -r count | first 10 | to json)

# Known vuln / scan paths
let vuln_keys = ["phpmyadmin", "admin", ".git", "config.php", "shell", "eval", "uploads", "backup", ".env", "wp-", "drupal", "cgi-bin", "php", "test", "index.php"]
let scan = ($rows | where {|r|
    let u = ($r.RequestURI | into string | str downcase)
    ([".git",".env","phpmyadmin","config","backup",".bak","shell","cmd.php","eval"]) | any {|k| ($u | str contains $k)}
})
print $"VULN_SCAN_EVENTS ($scan | length)"
print $"VULN_SCAN_IPS ($scan | get SourceIp | uniq | length)"
print "VULN_TOP_URIS"
print ($scan | get RequestURI | uniq --count | sort-by -r count | first 15 | to json)
