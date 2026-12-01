// Analyse LiteLLM (port 4000) portée depuis le script nushell.
// Détection des tentatives d'atteinte de la clé API maître par role/team.

use anyhow::Result;
use polars::prelude::*;

fn cstr(col: &Column, i: usize) -> String {
    col.get(i)
        .ok()
        .and_then(|av| av.extract_str().map(|s| s.to_string()))
        .unwrap_or_default()
}

fn cbool(col: &Column, i: usize) -> bool {
    match col.get(i) {
        Ok(AnyValue::Boolean(b)) => b,
        _ => false,
    }
}

/// Corps de requête candidat (JSON) : détecte la présence de "sk-" (clé API).
#[allow(dead_code)]
fn is_sk_body(b: &str) -> bool {
    b.contains("sk-") || b.contains("Bearer")
}

/// litellm_analysis : type, count, ips uniques, utilisateurs.
pub struct LiteLLM {
    pub key_attempts: i64,
    pub attack_ips: i64,
    pub first_seen: String,
    pub last_seen: String,
}

/// Analyse des tentatives d'atteinte clé API dans le flux HTTP (Description=LiteLLM).
/// body brut: on cherche "sk-" dans Body (et fallback dans les headers JSON).
pub fn litellm_analysis(http: &LazyFrame) -> Result<LiteLLM> {
    let sk_cond = col("Body").str().contains(lit("sk-"), false);
    let df = http
        .clone()
        .filter(col("Description").str().contains(lit("LiteLLM"), false))
        .select([
            col("Body"),
            col("SourceIp"),
            col("DateTime"),
            sk_cond.alias("_has_sk"),
        ])
        .collect()?;
    if df.height() == 0 {
        return Ok(LiteLLM {
            key_attempts: 0,
            attack_ips: 0,
            first_seen: String::new(),
            last_seen: String::new(),
        });
    }
    let has_sk = df.column("_has_sk")?;
    let src = df.column("SourceIp")?;
    let dt = df.column("DateTime")?;
    let mut key_attempts = 0i64;
    let mut ips = std::collections::HashSet::new();
    let mut first = String::new();
    let mut last = String::new();
    for i in 0..df.height() {
        if cbool(has_sk, i) {
            key_attempts += 1;
            let s = cstr(src, i);
            if !s.is_empty() {
                ips.insert(s);
            }
            let d = cstr(dt, i);
            if first.is_empty() {
                first = d.clone();
            }
            last = d;
        }
    }
    Ok(LiteLLM {
        key_attempts,
        attack_ips: ips.len() as i64,
        first_seen: first,
        last_seen: last,
    })
}
