// Chargement des fichiers NDJSON Beelzebub (rotations .gz + flux live).
// Reproche load-all du script : lit chaque fichier une fois, extrait `event`,
// sélectionne les colonnes union, split par protocole, déduplique.

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use polars::chunked_array::builder::CategoricalChunkedBuilder;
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

/// Colonnes basses cardinalité encodées en Categorical pendant le chargement
/// (dictionnaire partagé par colonne -> fort gain mémoire sur la grosse frame HTTP).
/// Ne pas y mettre de colonne utilisée par `.str.*` en aval (ex. Description, Body).
pub const LOWCARD_HTTP: &[&str] = &[
    "Protocol", "Msg", "Handler", "HTTPMethod", "TLSServerName", "HostHTTPRequest",
];

/// Colonnes encodées en Categorical par protocole (HTTP uniquement : les autres flux
/// sont minuscules et on borne le risque de non-fidélité).
pub fn lowcard_for(proto: &str) -> &'static [&'static str] {
    match proto {
        "HTTP" => LOWCARD_HTTP,
        _ => &[],
    }
}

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

/// Tampon d'une colonne pendant l'accumulation : chaîne Utf8 (haute cardinalité)
/// ou Categorical (basse cardinalité) pour ne stocker que des codes u32 à la volée.
enum CBuf {
    Str(Vec<String>),
    Cat(CategoricalChunkedBuilder<Categorical32Type>),
}

/// Accumulateur d'un protocole : marqueur, projection et tampons par colonne.
struct ProtoAcc {
    proto: &'static str,
    cols: &'static [&'static str],
    bufs: Vec<CBuf>,
}

fn make_acc(cols: &'static [&'static str], proto: &'static str) -> ProtoAcc {
    let lowcard = lowcard_for(proto);
    let mut bufs = Vec::with_capacity(cols.len());
    for c in cols {
        if lowcard.contains(c) {
            let dtype = DataType::from_categories(Categories::new(
                PlSmallStr::from(c.to_string()),
                PlSmallStr::from_static(""),
                CategoricalPhysical::U32,
            ));
            bufs.push(CBuf::Cat(CategoricalChunkedBuilder::<Categorical32Type>::new(
                PlSmallStr::from(c.to_string()),
                dtype,
            )));
        } else {
            bufs.push(CBuf::Str(Vec::new()));
        }
    }
    ProtoAcc { proto, cols, bufs }
}

/// Lit un fichier NDJSON en une passe et répartit chaque ligne `event` vers les
/// tampons des 4 accumulateurs. Les colonnes basse cardinalité sont encodées en
/// Categorical sur place (fort gain mémoire sur la grosse frame HTTP).
fn accumulate(path: &str, accs: &mut [ProtoAcc; 4]) -> Result<()> {
    let r = open_maybe_gz(path)?;
    let br = BufReader::new(r);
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
        for acc in accs.iter_mut() {
            if acc.proto != protocol {
                continue;
            }
            for (ci, c) in acc.cols.iter().enumerate() {
                let val = value_to_string(map.get(*c).unwrap_or(&null));
                match &mut acc.bufs[ci] {
                    CBuf::Str(v) => v.push(val),
                    CBuf::Cat(b) => b.append_str(&val)?,
                }
            }
            break;
        }
    }
    Ok(())
}

fn build_frame(acc: ProtoAcc) -> Result<DataFrame> {
    let cols = acc.cols;
    let mut columns: Vec<Column> = Vec::with_capacity(cols.len());
    let mut height = 0usize;
    for (c, buf) in cols.iter().zip(acc.bufs.into_iter()) {
        match buf {
            CBuf::Str(v) => {
                height = v.len();
                let refs: Vec<&str> = v.iter().map(|s| s.as_str()).collect();
                columns.push(Column::new(c.to_string().into(), &refs[..]));
            }
            CBuf::Cat(b) => {
                columns.push(Column::from(b.finish().into_series()));
            }
        }
    }
    Ok(DataFrame::new(height, columns)?)
}

/// Charge tous les fichiers et retourne les 4 frames protocole dédupliquées.
pub fn load_all(filelist: &[String]) -> Result<Fluxes> {
    let mut accs: [ProtoAcc; 4] = [
        make_acc(COLSSH, "SSH"),
        make_acc(COLHTTP, "HTTP"),
        make_acc(COLTCP, "TCP"),
        make_acc(COLTELL, "TELNET"),
    ];
    for path in filelist {
        eprintln!("load: {}", path);
        accumulate(path, &mut accs)?;
    }
    let [sa, ha, ta, te] = accs;
    let ssh = build_frame(sa)?;
    let http = build_frame(ha)?;
    let tcp = build_frame(ta)?;
    let tel = build_frame(te)?;
    eprintln!(
        "lignes brutes (avant dédup): ssh={} http={} tcp={} tel={}",
        ssh.height(),
        http.height(),
        tcp.height(),
        tel.height()
    );

    let de_dup = |df: DataFrame, subset: &[&str], tag: &str| -> Result<DataFrame> {
        let t0 = std::time::Instant::now();
        let out = df
            .lazy()
            .unique(
                Some(by_name(subset.iter().map(|c| *c), true, false)),
                UniqueKeepStrategy::First,
            )
            .collect()?;
        eprintln!("  dédup {} : {} lignes en {:?}", tag, out.height(), t0.elapsed());
        Ok(out)
    };

    let ssh = de_dup(ssh, &["ID", "Protocol", "Msg", "Handler", "DateTime"], "ssh")?.lazy();
    let http = de_dup(http, &["ID", "Protocol", "Msg", "Handler", "DateTime"], "http")?.lazy();
    let tcp = de_dup(
        tcp,
        &[
            "DateTime", "SourceIp", "Protocol", "ID", "Msg", "Handler", "Description",
            "Command", "CommandRaw", "CommandOutput", "Status", "User", "Password",
        ],
        "tcp",
    )?
    .lazy();
    let tel = de_dup(tel, &["ID", "Protocol", "Msg", "Handler", "DateTime"], "tel")?.lazy();

    Ok(Fluxes { ssh, http, tcp, tel })
}

/// Les 4 frames protocole dédupliquées.
pub struct Fluxes {
    pub ssh: LazyFrame,
    pub http: LazyFrame,
    pub tcp: LazyFrame,
    pub tel: LazyFrame,
}
