let ev = (open --raw log/beelzebub.json.1.gz | gzip -d | lines
  | each { |l| let e = ($l | from json | get event); if ($e.Protocol == "TCP" and (($e.Description | default "") | str contains "MongoDB") and (($e.CommandRaw | default "") | is-not-empty)) { $e } else { null } }
  | where { $in != null } | first 3)
$ev | each { |e|
  print $"Msg=($e.Msg)"
  print $"  CommandRaw type: ($e.CommandRaw | describe | str substring 0..40)"
  print $"  CommandRaw chars: ($e.CommandRaw | str length)"
  print $"  utf8 bytes: ($e.CommandRaw | encode utf8 | length)"
  print $"  replacement chars: (($e.CommandRaw | split chars | where { $in == "\u{FFFD}" } | length))"
  print $"  hex debut: ($e.CommandRaw | encode utf8 | encode hex | str substring 0..48)"
}
