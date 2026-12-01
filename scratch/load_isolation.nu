let filelist = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"
# simule le coût actuel: on compte juste les temps par passe
def proto_pass [proto: string] {
  let t0 = (date now | into int)
  $filelist | each { |$in|
      polars open $in -t ndjson --infer-schema 5000 | try { polars get event | polars unnest event | polars filter ((polars col Protocol) == $proto) } | polars collect
    } | reduce {|it,acc| $it | polars concat $acc} | polars unique --subset [ID]
  print $"[($proto)] $((date now | into int) - $t0)ms"
}
print "=== actuel: 1 passe par protocole (4 passes completes) ==="
proto_pass "SSH"
