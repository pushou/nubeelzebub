# Trace the implant campaign (astats / netai / $MINER / $BOT / $SCAN)
let files = (ls log/beelzebub.json.*.gz | get name)
let dfssh = $files
  | each {|f| polars open $f -t ndjson --infer-schema 5000
      | try { polars get event | polars unnest event
              | polars filter ((polars col Protocol) == "SSH")
              | polars select [User Password DateTime Command SourceIp Description] }}
  | reduce {|it, acc| $it | polars concat $acc }
  | polars collect

let rows = ($dfssh | polars into-nu | sort-by DateTime)

# IPs that ran the implant / miner / scan campaign
let keys = ["astats", "netai", "start_bg", "stop_if_running", "$MINER", "$BOT", "$SCAN", "non-amd64", "DECIZIE"]
let hits = ($rows | where {|r|
    let c = ($r.Command | into string)
    ($keys | any {|k| ($c | str contains $k)})
})
print $"IMPLANT_CAMPAIGN_EVENTS ($hits | length)"
print $"IMPLANT_CAMPAIGN_IPS ($hits | get SourceIp | uniq | length)"
print "IMPLANT_IP_BREAKDOWN"
print ($hits | get SourceIp | uniq --count | sort-by -r count | to json)
print "IMPLANT_USERS"
print ($hits | get User | uniq --count | sort-by -r count | to json)
print "IMPLANT_PASSWORDS"
print ($hits | get Password | uniq --count | sort-by -r count | to json)
print "IMPLANT_DESCRIPTIONS"
print ($hits | get Description | uniq --count | sort-by -r count | to json)
print "IMPLANT_DATE_RANGE"
print $"MIN ($hits | get DateTime | sort | first)  MAX ($hits | get DateTime | sort | last)"
