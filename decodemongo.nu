# Module de décodage du wire-protocol MongoDB.
#
# Dans les logs Beelzebub, CommandRaw est une chaîne texte contenant des
# séquences d'échappement LITTÉRALES de la forme \xNN (deux backslashes dans
# le JSON), et non des octets bruts. Il faut donc reconstituer les octets à
# partir de ces jetons hexadécimaux avant de lire l'en-tête BSON — encoder la
# chaîne telle quelle en UTF-8 gonflerait les tailles et fausserait tout.

# Convertit une chaîne "\xNN\xNN..." en chaîne hexadécimale continue.
export def raw-to-hex [s: string] {
  ($s | split row '\x' | skip 1 | each { |p|
    let hx = ($p | str substring 0..1)
    if ($hx | parse -r '^[0-9a-fA-F]{2}$' | is-empty) { "00" } else { $hx }
  } | str join)
}

# Cette fonction prend maintenant uniquement la chaîne binaire en entrée
export def decode-command [cmd_str: string] {
    # 1. Reconstitution des octets bruts puis hexadécimal
    let hex = (raw-to-hex $cmd_str)
    let actual_len = (($hex | str length) / 2)

    # 2. Décodage de l'en-tête MongoDB (Little Endian)
    let header = if $actual_len >= 16 {
        let b0 = ("0x" + ($hex | str substring 0..1) | into int)
        let b1 = ("0x" + ($hex | str substring 2..3) | into int)
        let b2 = ("0x" + ($hex | str substring 4..5) | into int)
        let b3 = ("0x" + ($hex | str substring 6..7) | into int)

        let op0 = ("0x" + ($hex | str substring 24..25) | into int)
        let op1 = ("0x" + ($hex | str substring 26..27) | into int)
        let op2 = ("0x" + ($hex | str substring 28..29) | into int)
        let op3 = ("0x" + ($hex | str substring 30..31) | into int)

        {
            claimed_len: ($b0 + ($b1 * 256) + ($b2 * 65536) + ($b3 * 16777216)),
            op_code: ($op0 + ($op1 * 256) + ($op2 * 65536) + ($op3 * 16777216))
        }
    } else {
        { claimed_len: 0, op_code: 0 }
    }

    # 3. Nom de l'opcode MongoDB (0 = en-tête illisible / trame tronquée)
    let op_name = (match $header.op_code {
      1 => "OP_REPLY"
      2001 => "OP_UPDATE"
      2002 => "OP_INSERT"
      2004 => "OP_QUERY"
      2005 => "OP_GET_MORE"
      2006 => "OP_DELETE"
      2007 => "OP_KILL_CURSORS"
      2012 => "OP_COMPRESSED"
      2013 => "OP_MSG"
      _ => "inconnu"
    })

    # 4. Nature réelle du premier octet : le port 27017 est surtout sondé par
    #    des scanners TLS/HTTP, pas par des clients MongoDB. Un message Mongo
    #    valide commence par une taille <= 48 Mo et un opcode connu, ce que
    #    le premier octet permet de trier rapidement.
    let b0 = ("0x" + ($hex | str substring 0..1) | into int)
    let kind = (if $actual_len < 16 {
      "trop court"
    } else if ([22, 23] | any { $b0 == $in }) {
      "enregistrement TLS"
    } else if ($b0 == 72) {
      "début HTTP (H)"
    } else if ($header.op_code >= 2001 and $header.op_code <= 2013) {
      "wire-protocol Mongo"
    } else {
      "brut / inconnu"
    })

    # 5. Retourne un record avec les infos
    {
        kind: $kind,
        op: $header.op_code,
        op_name: $op_name,
        valid_op: ($header.op_code >= 2001 and $header.op_code <= 2013),
        claimed: $header.claimed_len,
        actual: $actual_len,
        is_attack: ($header.claimed_len > ($actual_len + 5)),
        preview: ($hex | str substring 0..20)
    }
}
