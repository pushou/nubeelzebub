# Top IPs across ALL protocols + password intel + confirmed compromised
let s = (open json/soc_export.json)
print "PASSWORD_INTEL:"
print ($s | get password_intelligence | to json | str substring 0..1200)
print "CONFIRMED_COMPROMISED_TYPE:"
let cc = ($s | get confirmed_compromised)
print $"CONFIRMED_TYPE ($cc | describe)"
print $"CONFIRMED_LEN ($cc | length)"
print ($cc | to json | str substring 0..800)

# Overall top IPs across every protocol (gz)
let files = (ls log/beelzebub.json.*.gz | get name)
let alldf = $files
  | each {|f| polars open $f -t ndjson --infer-schema 5000
      | try { polars get event | polars unnest event | polars select [SourceIp Protocol] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect
let allrows = ($alldf | polars into-nu)
print $"ALL_GZ_EVENTS ($allrows | length)"
print $"ALL_GZ_UNIQUE_IPS ($allrows | get SourceIp | uniq | length)"
print "PROTOCOL_DIST"
print ($allrows | get Protocol | uniq --count | sort-by -r count | to json)
print "TOP_20_OVERALL_IPS"
print ($allrows | get SourceIp | uniq --count | sort-by -r count | first 20 | to json)
