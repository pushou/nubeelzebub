let files = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"
let rows = ($files | par-each {|f|
  let opened = (open --raw $f)
  let content = (if $f =~ "\.gz$" { $opened | gzip -d } else { $opened })
  $content | from json --objects | get event | filter { $it.Protocol == "TCP" }
    | select Description SourcePort Msg
}) | flatten
$rows | group-by --to-table Description | insert ports { $it.items.SourcePort | uniq | str join "," } | insert n { $it.items | length } | reject items | sort-by -r n | print
