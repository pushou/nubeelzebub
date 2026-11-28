let a = ([[ID Msg SrcIP]; ["1" "start" "9.9.9.9"] ["1" "end" ""] ["2" "start" "8.8.8.8"] ["2" "end" ""]] | polars into-df)
print "input:"; print ($a | polars into-nu)
let lk = ($a | polars into-lazy
  | polars filter ((polars col Msg) != "end")
  | polars select [ID SrcIP]
  | polars unique --subset [ID]
  | polars rename [SrcIP] [LookupIp])
print "lookup:"; print ($lk | polars collect | polars into-nu)
let j = ($a | polars into-lazy
  | polars join -l $lk ID
  | polars with-column [(polars when ((polars col SrcIP) != "") (polars col SrcIP)
      | polars otherwise (polars col LookupIp) | polars as IP)])
print "joint:"; print ($j | polars collect | polars into-nu)
