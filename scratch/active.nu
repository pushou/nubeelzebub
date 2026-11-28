# Active (non-gz) log: use `from ssv`-free JSON parse of whole file if possible
# Beelzebub active log is JSON Lines (ndjson). Parse each line, skip errors.
let ev = (open --raw log/beelzebub.json
  | str replace '\n' '\n'
  | lines
  | where {|l| ($l | str contains "\"event\"") }
  | each {|l|
    try {
      $l | from json
    } catch {
      { skip: true }
    }
  }
  | where {|o| ($o.skip? == null) }
  | get event
  | where {|e| $e != null and $e.Protocol != null })

let n = ($ev | length)
let mn = ($ev | get DateTime | sort | first)
let mx = ($ev | get DateTime | sort | last)
print $"ACTIVE_N ($n)"
print $"ACTIVE_MIN ($mn)"
print $"ACTIVE_MAX ($mx)"
print "ACTIVE_PROTO:"
print ($ev | get Protocol | uniq --count | sort-by -r count | to json)
print "ACTIVE_TOP_IPS:"
print ($ev | get SourceIp | uniq --count | sort-by -r count | first 10 | to json)
let sshc = ($ev | where {|r| $r.Protocol == "SSH" } | where {|r| ($r.Command | into string | str trim | str length) > 0 })
print $"ACTIVE_SSH_CMD_EVENTS ($sshc | length)"
print $"ACTIVE_SSH_CMD_IPS ($sshc | get SourceIp | uniq | length)"
