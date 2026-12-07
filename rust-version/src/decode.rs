// Décodage des modules nushell decode_b64.nu et decodemongo.nu.
#![allow(dead_code)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

/// Décode une chaîne contenant des jetons littéraux "\xNN" en une chaîne hex
/// continue (raw-to-hex de decodemongo.nu).
pub fn raw_to_hex(s: &str) -> String {
    let mut hex = String::new();
    // split sur le jeton littéral "\x"
    let parts: Vec<&str> = s.split("\\x").collect();
    for p in parts.iter().skip(1) {
        let hx: String = p.chars().take(2).collect();
        if hx.len() == 2 && hx.chars().all(|c| c.is_ascii_hexdigit()) {
            hex.push_str(&hx);
        } else {
            hex.push_str("00");
        }
    }
    hex
}

fn hex_byte(hex: &str, start: usize) -> u32 {
    // extrait 2 chiffres hex à partir de l'index start (octets)
    let i = start * 2;
    if i + 2 <= hex.len() {
        u32::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0)
    } else {
        0
    }
}

/// Décodage du wire-protocol MongoDB d'une quasi-chaîne "\xNN...".
pub struct MongoDecoded {
    pub kind: String,
    pub op: u32,
    pub op_name: String,
    pub valid_op: bool,
    pub claimed: u64,
    pub actual: u64,
    pub is_attack: bool,
    pub preview: String,
}

pub fn decode_command(cmd_str: &str) -> MongoDecoded {
    let hex = raw_to_hex(cmd_str);
    let actual_len = (hex.len() / 2) as u64;

    let (claimed_len, op_code) = if actual_len >= 16 {
        let b0 = hex_byte(&hex, 0);
        let b1 = hex_byte(&hex, 1);
        let b2 = hex_byte(&hex, 2);
        let b3 = hex_byte(&hex, 3);
        let claimed = b0 + b1 * 256 + b2 * 65536 + b3 * 16777216;
        let op0 = hex_byte(&hex, 12);
        let op1 = hex_byte(&hex, 13);
        let op2 = hex_byte(&hex, 14);
        let op3 = hex_byte(&hex, 15);
        let op = op0 + op1 * 256 + op2 * 65536 + op3 * 16777216;
        (claimed, op)
    } else {
        (0, 0)
    };

    let op_name = match op_code {
        1 => "OP_REPLY",
        2001 => "OP_UPDATE",
        2002 => "OP_INSERT",
        2004 => "OP_QUERY",
        2005 => "OP_GET_MORE",
        2006 => "OP_DELETE",
        2007 => "OP_KILL_CURSORS",
        2012 => "OP_COMPRESSED",
        2013 => "OP_MSG",
        _ => "inconnu",
    };

    let b0 = hex_byte(&hex, 0);
    let kind = if actual_len < 16 {
        "trop court".to_string()
    } else if b0 == 22 || b0 == 23 {
        "enregistrement TLS".to_string()
    } else if b0 == 72 {
        "début HTTP (H)".to_string()
    } else if (2001..=2013).contains(&op_code) {
        "wire-protocol Mongo".to_string()
    } else {
        "brut / inconnu".to_string()
    };

    let preview = {
        let end = hex.len().min(20);
        hex[..end].to_string()
    };

    MongoDecoded {
        kind,
        op: op_code,
        op_name: op_name.to_string(),
        valid_op: (2001..=2013).contains(&op_code),
        claimed: claimed_len as u64,
        actual: actual_len,
        is_attack: (claimed_len as u64) > (actual_len + 5),
        preview,
    }
}

/// Remplace tout caractère non imprimable ASCII (contrôles, U+FFFD, etc.)
/// par '?' pour éviter les panics papergrid et les JSON corrompus.
/// Équivalent de sanitize-printable de decode_b64.nu.
pub fn sanitize_printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == '\n' || c == '\t' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Décode base64 avec la logique de decode_b64.nu, retourne soit la chaîne
/// décodée si elle est à forte teneur en caractères imprimables, soit l'originale.
pub fn decode_b64_value(cmd: &str) -> String {
    let len = cmd.chars().count();
    if len < 16 {
        return cmd.to_string();
    }
    // pure base64 ? (tous les chars dans A-Za-z0-9+/=)
    let is_pure = cmd
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=');
    if is_pure {
        let padded = match len % 4 {
            2 => format!("{}==", cmd),
            3 => format!("{}=", cmd),
            _ => cmd.to_string(),
        };
        // décodage base64 → bytes latins1
        if let Ok(bytes) = STANDARD.decode(padded.as_bytes()) {
            let decoded = sanitize_printable(&String::from_utf8_lossy(&bytes));
            let printable = decoded
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == '\n' || *c == '\t')
                .count();
            let total = decoded.chars().count();
            let ratio = if total > 0 {
                printable as f64 / total as f64
            } else {
                0.0
            };
            if ratio > 0.6 && printable > 10 {
                return decoded;
            }
        }
        return cmd.to_string();
    }
    // base64 embarquée: echo X | base64 -d
    if cmd.contains("base64 -d") || cmd.contains("base64 --decode") {
        let tokens: Vec<&str> = cmd.split(' ').collect();
        let mut pipe_idx = -1i32;
        for (i, t) in tokens.iter().enumerate() {
            if *t == "|" {
                pipe_idx = i as i32;
                break;
            }
        }
        if pipe_idx > 1 {
            let mut b64_str = String::new();
            for t in &tokens[1..pipe_idx as usize] {
                b64_str.push_str(t);
            }
            b64_str = b64_str.replace('\'', "").replace('"', "");
            if b64_str.chars().count() >= 16 {
                let e_mod = b64_str.chars().count() % 4;
                let e_padded = match e_mod {
                    2 => format!("{}==", b64_str),
                    3 => format!("{}=", b64_str),
                    _ => b64_str.to_string(),
                };
                if let Ok(bytes) = STANDARD.decode(e_padded.as_bytes()) {
                    let decoded = sanitize_printable(&String::from_utf8_lossy(&bytes));
                    let printable = decoded
                        .chars()
                        .filter(|c| c.is_ascii_graphic() || *c == '\n' || *c == '\t')
                        .count();
                    let total = decoded.chars().count();
                    let ratio = if total > 0 {
                        printable as f64 / total as f64
                    } else {
                        0.0
                    };
                    if ratio > 0.6 && printable > 10 {
                        return decoded;
                    }
                }
            }
        }
    }
    cmd.to_string()
}
