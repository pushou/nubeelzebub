# Decode inspection: show meaningful decoded payloads from decoded.json
let dec = (open json/decoded.json)
print $"TOTAL_DECODED_ENTRIES ($dec | length)"

let changed = ($dec | where {|r| ($r.decoded | str trim) != ($r.Command | str trim) })
print $"CHANGED_FROM_ORIGINAL ($changed | length)"

# Show distinct decoded payloads (truncated)
let distinct = ($changed | get decoded | uniq | sort-by {|x| ($x | str length) } -r | first 25)
print "DISTINCT_DECODED (longest first, 25):"
$distinct | each {|x|
    let h = ($x | str substring 0..200)
    print $h
    print "----"
}
