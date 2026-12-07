export def sanitize-printable []: string -> string {
    # Remplace tout caractère non imprimable ASCII (contrôles, U+FFFD, etc.)
    # par '?' pour éviter les panics papergrid et les JSON corrompus.
    $in | str replace --all --regex '[^\x20-\x7E\n\t]' '?'
}

export def decode-b64 [] {
    $in | each { |row|
        let cmd = $row.Command
        let len = ($cmd | str length)

        if $len < 16 {
            { Command: $cmd, longueur: $len, decoded: $cmd }
        } else if ($cmd | str replace --all --regex '[A-Za-z0-9+/=]' '' | str length) == 0 {
            # ── Pure base64 (all chars are A-Za-z0-9+/=) ──
            let mod = ($len mod 4)
            let padded = (if $mod == 2 { $cmd + "==" } else if $mod == 3 { $cmd + "=" } else { $cmd })

            let decoded = (try {
                $padded | decode base64 | decode iso-8859-1 | into string | sanitize-printable
            } catch {
                null
            })

            if $decoded != null {
                let printable = ($decoded | str replace --all --regex '[^\x20-\x7E\n\t]' '' | str length)
                let total = ($decoded | str length)
                let ratio = if $total > 0 { ($printable | into float) / ($total | into float) } else { 0.0 }

                if $ratio > 0.6 and $printable > 10 {
                    { Command: $cmd, longueur: $len, decoded: $decoded }
                } else {
                    { Command: $cmd, longueur: $len, decoded: $cmd }
                }
            } else {
                { Command: $cmd, longueur: $len, decoded: $cmd }
            }
        } else {
            # ── Embedded base64: echo X | base64 -d ──
            if ($cmd =~ "base64\\s+-d|base64\\s+--decode") {
                # Extract tokens between echo/printf and the pipe to base64 -d
                let tokens = ($cmd | split row " ")
                let pipe_matches = ($tokens | enumerate | where $it.item == "|")
                let pipe_idx = (if ($pipe_matches | length) > 0 { ($pipe_matches | get index | first) } else { -1 })

                if $pipe_idx > 1 {
                    let b64_str = ($tokens | slice 1..($pipe_idx - 1) | str join "" | str replace "'" "" | str replace '"' "")

                    if ($b64_str | str length) >= 16 {
                        let e_mod = (($b64_str | str length) mod 4)
                        let e_padded = (if $e_mod == 2 { $b64_str + "==" } else if $e_mod == 3 { $b64_str + "=" } else { $b64_str })

                        let e_decoded = (try {
                            $e_padded | decode base64 | decode iso-8859-1 | into string | sanitize-printable
                        } catch {
                            null
                        })

                        if $e_decoded != null {
                            let e_printable = ($e_decoded | str replace --all --regex '[^\x20-\x7E\n\t]' '' | str length)
                            let e_total = ($e_decoded | str length)
                            let e_ratio = if $e_total > 0 { ($e_printable | into float) / ($e_total | into float) } else { 0.0 }

                            if $e_ratio > 0.6 and $e_printable > 10 {
                                { Command: $cmd, longueur: $len, decoded: $e_decoded }
                            } else {
                                { Command: $cmd, longueur: $len, decoded: $cmd }
                            }
                        } else {
                            { Command: $cmd, longueur: $len, decoded: $cmd }
                        }
                    } else {
                        { Command: $cmd, longueur: $len, decoded: $cmd }
                    }
                } else {
                    { Command: $cmd, longueur: $len, decoded: $cmd }
                }
            } else {
                { Command: $cmd, longueur: $len, decoded: $cmd }
            }
        }
    }
}