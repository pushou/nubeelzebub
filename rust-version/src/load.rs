// Chargement des fichiers NDJSON Beelzebub (rotations .gz + flux live).
// Reproche load-all du script : lit chaque fichier une fois, extrait `event`,
// sélectionne les colonnes union, split par protocole, déduplique.

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use polars::prelude::*;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};

/// Colonnes union réunissant les projections de chaque protocole.
pub const COLSSH: &[&str] = &[
    "User", "Password", "DateTime", "RemoteAddr", "Protocol", "Command", "SourceIp", "ID",
    "Msg", "Handler", "Description",
];
pub const COLHTTP: &[&str] = &[
    "DateTime", "RemoteAddr", "Protocol", "SourceIp", "Headers", "Cookies", "UserAgent",
    "HostHTTPRequest", "Body", "HTTPMethod", "RequestURI", "TLSServerName", "Description",
    "ID", "Msg", "Handler",
];
pub const COLTCP: &[&str] = &[
    "DateTime", "SourceIp", "Protocol", "ID", "Msg", "Handler", "Description", "Command",
    "CommandRaw", "CommandOutput", "Status", "User", "Password",
];
pub const COLTELL: &[&str] = &[
    "DateTime", "SourceIp", "Protocol", "ID", "Msg", "Handler", "Description", "User",
    "Password", "Command", "Status",
];

#[allow(dead_code)]
pub fn union_cols() -> Vec<String> {
    let mut s: Vec<String> = Vec::new();
    for col in COLSSH.iter().chain(COLHTTP).chain(COLTCP).chain(COLTELL) {
        if !s.iter().any(|c| c == col) {
            s.push(col.to_string());
        }
    }
    s
}

/// Liste des fichiers de log dans `dir` : rotations lexicographiques puis fichier live.
pub fn filelist(dir: &str) -> Result<Vec<String>> {
    let mut names: Vec<String> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .map(|f| f.to_string_lossy().starts_with("beelzebub.json"))
                .unwrap_or(false)
        })
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>();
    names.sort();
    let live = format!("{}/beelzebub.json", dir);
    names.retain(|n| n != &live);
    names.push(live);
    Ok(names)
}

fn open_maybe_gz(path: &str) -> Result<Box<dyn Read>> {
    if path.ends_with(".gz") {
        Ok(Box::new(GzDecoder::new(
            File::open(path).with_context(|| format!("ouverture {}", path))?,
        )))
    } else {
        Ok(Box::new(
            File::open(path).with_context(|| format!("ouverture {}", path))?,
        ))
    }
}

fn value_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

/// Lit un fichier NDJSON en une passe et répartit chaque ligne `event` vers
/// les 4 projections protocole (étroites). Évite de matérialiser la large
/// frame union, ce qui borne le pic mémoire aux colonnes réellement utiles.
fn read_file_split(path: &str) -> Result<[DataFrame; 4]> {
    let r = open_maybe_gz(path)?;
    let br = BufReader::new(r);
    let proto_specs: [&(&[&str], &str); 4] = [
        &(COLSSH, "SSH"),
        &(COLHTTP, "HTTP"),
        &(COLTCP, "TCP"),
        &(COLTELL, "TELNET"),
    ];
    // <proto, colonne de COLx> -> Vec<String>
    let maxcols = COLSSH.len().max(COLHTTP.len()).max(COLTCP.len()).max(COLTELL.len());
    let mut bufs: Vec<Vec<Vec<String>>> = (0..4).map(|_| {
        (0..maxcols).map(|_| Vec::new()).collect()
    }).collect();
    let null = serde_json::Value::Null;
    for (i, line) in br.lines().enumerate() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line)
            .with_context(|| format!("JSON invalide ligne {} de {}", i + 1, path))?;
        let map = match v.get("event").and_then(|ev| ev.as_object()) {
            Some(map) => map,
            None => continue,
        };
        let protocol = map
            .get("Protocol")
            .and_then(|p| p.as_str())
            .unwrap_or("");
        for (pi, (cols, name)) in proto_specs.iter().enumerate() {
            if *name != protocol {
                continue;
            }
            for (ci, c) in cols.iter().enumerate() {
                bufs[pi][ci].push(value_to_string(map.get(*c).unwrap_or(&null)));
            }
            break;
        }
    }
    let mut out: Vec<DataFrame> = Vec::with_capacity(4);
    for (pi, (cols, _)) in proto_specs.iter().enumerate() {
        let colnames = *cols;
        let height = bufs[pi][0].len();
        let mut columns: Vec<Column> = Vec::with_capacity(colnames.len());
        for (ci, c) in colnames.iter().enumerate() {
            let values = &bufs[pi][ci];
            let refs: Vec<&str> = values.iter().map(|s| s.as_str()).collect();
            columns.push(Column::new(c.to_string().into(), &refs[..]));
            // libère le buffer source de ce protocole au fur et à mesure
            bufs[pi][ci] = Vec::new();
        }
        out.push(DataFrame::new(height, columns)?);
    }
    Ok([out.remove(0), out.remove(0), out.remove(0), out.remove(0)])
}


fn vstack_all(frames: Vec<DataFrame>) -> Result<DataFrame> {
    let mut it = frames.into_iter();
    let mut out = it.next().unwrap_or_else(DataFrame::empty);
    for df in it {
        out = out.vstack(&df)?;
    }
    Ok(out)
}

/// Charge tous les fichiers et retourne les 4 frames protocole dédupliquées.
pub fn load_all(filelist: &[String]) -> Result<Fluxes> {
    let mut acc_ssh: Vec<DataFrame> = Vec::new();
    let mut acc_http: Vec<DataFrame> = Vec::new();
    let mut acc_tcp: Vec<DataFrame> = Vec::new();
    let mut acc_tel: Vec<DataFrame> = Vec::new();
    for path in filelist {
        eprintln!("load: {}", path);
        let [s, h, t, te] = read_file_split(path)?;
        acc_ssh.push(s);
        acc_http.push(h);
        acc_tcp.push(t);
        acc_tel.push(te);
    }
    let ssh = vstack_all(acc_ssh)?;
    let http = vstack_all(acc_http)?;
    let tcp = vstack_all(acc_tcp)?;
    let tel = vstack_all(acc_tel)?;
    eprintln!(
        "lignes brutes (avant dédup): ssh={} http={} tcp={} tel={}",
        ssh.height(),
        http.height(),
        tcp.height(),
        tel.height()
    );

    let de_dup = |df: DataFrame, subset: &[&str]| -> Result<DataFrame> {
        Ok(df
            .clone()
            .lazy()
            .unique(
                Some(by_name(subset.iter().map(|c| *c), true, false)),
                UniqueKeepStrategy::First,
            )
            .collect()?)
    };

    let ssh = de_dup(ssh, &["ID", "Protocol", "Msg", "Handler", "DateTime"])?.lazy();
    let http = de_dup(http, &["ID", "Protocol", "Msg", "Handler", "DateTime"])?.lazy();
    let tcp = de_dup(
        tcp,
        &[
            "DateTime", "SourceIp", "Protocol", "ID", "Msg", "Handler", "Description",
            "Command", "CommandRaw", "CommandOutput", "Status", "User", "Password",
        ],
    )?
    .lazy();
    let tel = de_dup(tel, &["ID", "Protocol", "Msg", "Handler", "DateTime"])?.lazy();

    Ok(Fluxes { ssh, http, tcp, tel })
}

/// Les 4 frames protocole dédupliquées.
pub struct Fluxes {
    pub ssh: LazyFrame,
    pub http: LazyFrame,
    pub tcp: LazyFrame,
    pub tel: LazyFrame,
}
