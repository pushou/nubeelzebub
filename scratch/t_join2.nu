let a = ([[ID Msg SrcIP]; ["1" "start" "9.9.9.9"] ["1" "end" ""] ["2" "start" "8.8.8.8"] ["2" "end" ""]] | polars into-lazy)
let lk = ($a | polars filter ((polars col Msg) != "end") | polars select [ID SrcIP] | polars unique --subset [ID] | polars rename [SrcIP] [LookupIp])
print "=== variantes de join ==="
print "-- (polars col ID)"
print (($a | polars join -l $lk (polars col ID) | polars collect | polars into-nu) | to nuon --indent 1)
