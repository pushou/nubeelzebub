# Convertit une chaîne contenant des séquences littérales \xNN en octets bruts
def raw-to-bytes [s: string] {
  let parts = ($s | split row '\x')
  # la 1re partie pré-échappe tout caractère non-échappé ; on ne garde que
  # les jetons hexadécimaux valides en tête de chaque segment suivant
  let bytes = ($parts | skip 1 | each { |p|
    let hx = ($p | str substring 0..1)
    ("0x" + $hx | into int --radix 16)
  })
  ($bytes | into binary)
}

let ev = (open --raw log/beelzebub.json.1.gz | gzip -d | from json --objects | get event
  | each { |e|
      let raw = ($e | get -o CommandRaw | default "")
      if ($e.Protocol == "TCP" and (($e | get -o Description | default "") | str contains "MongoDB") and ($raw | is-not-empty)) { $e } else { null } }
  | where { $in != null } | first 3)
$ev | each { |e|
  let b = (raw-to-bytes $e.CommandRaw)
  let hex = ($b | encode hex)
  print $"Msg=($e.Msg) bytes=($b | length)"
  print $"  hex: ($hex | str substring 0..40)"
  let claimed = (("0x" + ($hex | str substring 6..7)) | into int --radix 16) + (("0x" + ($hex | str substring 4..5)) | into int --radix 16) * 256 + (("0x" + ($hex | str substring 2..3)) | into int --radix 16) * 65536 + (("0x" + ($hex | str substring 0..1)) | into int --radix 16) * 16777216
  print $"  claimed_len=($claimed) actual=($b | length)"
}
