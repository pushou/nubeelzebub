// Chargement des fichiers NDJSON Beelzebub (rotations .gz + flux live).
//
// Le chargement se fait en UNE passe manuelle de chaque fichier (ligne à ligne) :
//   - les lignes HTTP sont streamées directement dans json/flux_http.parquet par
//     row-groupes bornés (mémoire = O(lot)) + purges périodiques de l'allocateur ;
//   - les lignes SSH/TCP/TELNET (minuscules, quelques dizaines de milliers de
//     lignes) sont accumulées en mémoire puis dédupliquées comme dans le script
//     nushell (ex. ssh 16 811 -> 16 772, 39 doublons retirés).
//
// Ceci évite totalement le scan_ndjson lazy, dont le `collect()` matérialisait
// l'intégralité du dataset (toutes colonnes × toutes lignes de tous les fichiers,
// ~14 Go) avant même de filtrer par protocole — sortie volontaire du shape
// nushell, autorisée pour raison de mémoire, à résultats finaux égaux.
//
// Toutes les colonnes restent Utf8 ; les champs absents valent chaîne vide (""),
// exactement comme dans les parquets de référence (aucun null).
//
// Fidèle nushell : protocol = "HTTP" / "SSH" / "TCP" / "TELNET" (les autres
// lignes, sans Protocol notamment, sont ignorées) ; SSH/TCP/TELNET sont
// dédupliqués ; HTTP ne l'est pas (no-op avéré : 6 369 713 -> 6 369 713).

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use polars::io::parquet::write::BatchedWriter;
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

/// Uniquement le fichier de log le plus récent (par date de modification).
pub fn filelist_latest(dir: &str) -> Result<Vec<String>> {
    let all = filelist(dir)?;
    let mut best: Option<(String, std::time::SystemTime)> = None;
    for f in &all {
        if let Ok(m) = std::fs::metadata(f).and_then(|m| m.modified()) {
            if best.as_ref().map_or(true, |(_, b)| m > *b) {
                best = Some((f.clone(), m));
            }
        }
    }
    Ok(best.map(|(f, _)| vec![f]).unwrap_or_default())
}

/// Schéma (tout Utf8) du parquet HTTP : identique aux colonnes COLHTTP.
fn http_schema() -> Schema {
    Schema::from_iter(
        COLHTTP
            .iter()
            .map(|c| (PlSmallStr::from(c.to_string()), DataType::String)),
    )
}

/// Ouvre un fichier log, en gz ou en clair.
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

/// Convertit une valeur booléenne du JSON en chaîne.
fn value_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

/// Nombre de lignes d'un lot avant écriture du row-groupe (mémoire bornée à O(lot)).
const HTTP_BATCH: usize = 40_000;

/// Seuil (lignes HTTP) entre deux purges de l'allocateur (~200k lignes).
const CAPTURE_PURGE: usize = 200_000;

/// Purge de l'allocateur mimalloc : rend les pages libres à l'OS. À appeler
/// pendant la rafale d'allocation pour que le RSS ne grimpe pas avec le volume
/// transitoire total.
fn purge() {
    unsafe { libmimalloc_sys::mi_collect(true); }
}

/// Construit une DataFrame (colonnes toutes Utf8) à partir de tampons colonne.
fn vecss_to_df(cols: &[&str], bufs: &[Vec<String>]) -> Result<DataFrame> {
    let height = bufs[0].len();
    let mut columns = Vec::with_capacity(cols.len());
    for (name, v) in cols.iter().zip(bufs.iter()) {
        let refs: Vec<&str> = v.iter().map(|s| s.as_str()).collect();
        columns.push(Column::new(name.to_string().into(), &refs[..]));
    }
    Ok(DataFrame::new(height, columns)?)
}

/// Vide les tampons en un row-groupe du parquet et les réinitialise.
/// `cols` et `bufs` ont la même longueur.
fn flush_batch(
    bufs: &mut Vec<Vec<String>>,
    w: &mut BatchedWriter<&mut File>,
    cols: &[&str],
    written: &mut u64,
) -> Result<()> {
    let height = bufs[0].len();
    if height == 0 {
        return Ok(());
    }
    let df = vecss_to_df(cols, bufs)?;
    w.write_batch(&df)?;
    *written += height as u64;
    for b in bufs.iter_mut() {
        b.clear();
    }
    Ok(())
}

/// Les 4 flux protocole (http = lazy scan_parquet ; ssh/tcp/tel = lazy sur des
/// petites frames accumulées puis dédupliquées).
pub struct Fluxes {
    pub ssh: LazyFrame,
    pub http: LazyFrame,
    pub tcp: LazyFrame,
    pub tel: LazyFrame,
}

/// Passe de chargement unique : écrit json/flux_http.parquet (row-groupes bornés)
/// et retourne les flux SSH/TCP/TELNET (accumulés, minuscules, dédupliqués).
pub fn load_all(filelist: &[String]) -> Result<Fluxes> {
    std::fs::create_dir_all("json")?;
    let schema = http_schema();
    let mut f = File::create("json/flux_http.parquet")
        .with_context(|| "création json/flux_http.parquet".to_string())?;
    let mut w = ParquetWriter::new(&mut f).batched(&schema)?;

    let mut hbufs: Vec<Vec<String>> = (0..COLHTTP.len()).map(|_| Vec::new()).collect();
    let mut sbufs: Vec<Vec<String>> = (0..COLSSH.len()).map(|_| Vec::new()).collect();
    let mut tbufs: Vec<Vec<String>> = (0..COLTCP.len()).map(|_| Vec::new()).collect();
    let mut ebufs: Vec<Vec<String>> = (0..COLTELL.len()).map(|_| Vec::new()).collect();
    let mut written = 0u64;
    let mut nhttp = 0usize;
    let null = serde_json::Value::Null;

    for path in filelist {
        eprintln!("scan: {}", path);
        let br = BufReader::new(open_maybe_gz(path)?);
        for (i, iline) in br.lines().enumerate() {
            let line = iline.with_context(|| format!("ligne {} de {}", i + 1, path))?;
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
            let proto = map.get("Protocol").and_then(|p| p.as_str());
            match proto {
                Some("HTTP") => {
                    for (ci, c) in COLHTTP.iter().enumerate() {
                        hbufs[ci].push(value_to_string(map.get(*c).unwrap_or(&null)));
                    }
                    nhttp += 1;
                    if hbufs[0].len() >= HTTP_BATCH {
                        flush_batch(&mut hbufs, &mut w, COLHTTP, &mut written)?;
                        if nhttp % CAPTURE_PURGE == 0 {
                            purge();
                        }
                    }
                }
                Some("SSH") => {
                    for (ci, c) in COLSSH.iter().enumerate() {
                        sbufs[ci].push(value_to_string(map.get(*c).unwrap_or(&null)));
                    }
                }
                Some("TCP") => {
                    for (ci, c) in COLTCP.iter().enumerate() {
                        tbufs[ci].push(value_to_string(map.get(*c).unwrap_or(&null)));
                    }
                }
                Some("TELNET") => {
                    for (ci, c) in COLTELL.iter().enumerate() {
                        ebufs[ci].push(value_to_string(map.get(*c).unwrap_or(&null)));
                    }
                }
                _ => {} // autres protocoles / sans Protocol : hors scope (fidèle nushell)
            }
        }
        purge();
    }
    if !hbufs[0].is_empty() {
        flush_batch(&mut hbufs, &mut w, COLHTTP, &mut written)?;
    }
    w.finish()?;
    purge();
    eprintln!("http streamé: {} lignes HTTP, {} écrites", nhttp, written);

    let mut ssh = vecss_to_df(COLSSH, &sbufs)?;
    let mut tcp = vecss_to_df(COLTCP, &tbufs)?;
    let mut tel = vecss_to_df(COLTELL, &ebufs)?;

    // Déduplication fidèle : HTTP no-op (0 doublon), SSH/TCP/TELNET vrais doublons.
    let ssh_sub = ["ID", "Protocol", "Msg", "Handler", "DateTime"]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    let tel_sub = ["ID", "Protocol", "Msg", "Handler", "DateTime"]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    let tcp_sub = COLTCP.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    ssh = ssh.unique::<String, String>(Some(ssh_sub.as_slice()), UniqueKeepStrategy::First, None)?;
    tcp = tcp.unique::<String, String>(Some(tcp_sub.as_slice()), UniqueKeepStrategy::First, None)?;
    tel = tel.unique::<String, String>(Some(tel_sub.as_slice()), UniqueKeepStrategy::First, None)?;
    eprintln!(
        "ssh/tcp/tel (après unique) : {} / {} / {}",
        ssh.height(),
        tcp.height(),
        tel.height()
    );

    let http = LazyFrame::scan_parquet(
        PlRefPath::new("json/flux_http.parquet".to_string()),
        ScanArgsParquet::default(),
    )?;
    Ok(Fluxes {
        ssh: ssh.lazy(),
        http,
        tcp: tcp.lazy(),
        tel: tel.lazy(),
    })
}
