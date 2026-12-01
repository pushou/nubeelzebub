// Chargement des fichiers NDJSON Beelzebub (rotations .gz + flux live).
// Fidèle au load-all du script nushell : lit chaque fichier en lazy via
// scan_ndjson (streaming depuis le disque), unnest `event`, filtre par protocole,
// projette les colonnes, concatène en lazy, puis déduplique.
// => on ne matérialise jamais la frame HTTP complète en mémoire (pico RAS
//    comme nushell). Les colonnes basse cardinalité restent Utf8 (le scan natif
//    les déduit ainsi), le recast n'est donc plus nécessaire.

use anyhow::Result;
use polars::prelude::*;
use std::num::NonZeroUsize;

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

/// Scan NDJSON lazy d'un fichier (le moteur gère seul la décompression gz) et
/// dépliage du champ struct `event`.
fn scan_base(path: &str) -> Result<LazyFrame> {
    let lf = LazyJsonLineReader::new(PlRefPath::new(path.to_string()))
        .with_infer_schema_length(NonZeroUsize::new(5000))
        .finish()?;
    Ok(lf.unnest(cols(["event"]), None))
}

/// Filtre un protocole et projette ses colonnes ; comble `CommandRaw` absent des
/// vieux fichiers par une chaîne vide (fidèle au script nushell).
fn protocol_select(base: LazyFrame, proto: &str, cols: &[&str], has_cmdraw: bool) -> LazyFrame {
    let mut exprs: Vec<Expr> = Vec::with_capacity(cols.len());
    for c in cols {
        if *c == "CommandRaw" && !has_cmdraw {
            exprs.push(lit("").alias("CommandRaw"));
        } else {
            exprs.push(col(*c));
        }
    }
    base.filter(col("Protocol").eq(lit(proto))).select(exprs)
}

/// Sous-ensemble de dédup de chaque protocole (== script nushell).
fn dedup_subset(proto: &str) -> &'static [&'static str] {
    match proto {
        "HTTP" | "SSH" | "TELNET" => &["ID", "Protocol", "Msg", "Handler", "DateTime"],
        "TCP" => &[
            "DateTime",
            "SourceIp",
            "Protocol",
            "ID",
            "Msg",
            "Handler",
            "Description",
            "Command",
            "CommandRaw",
            "CommandOutput",
            "Status",
            "User",
            "Password",
        ],
        _ => &[],
    }
}

/// Charge tous les fichiers en lazy (streaming) et retourne les 4 flux protocole
/// dédupliqués, sans jamais matérialiser une grosse frame en RAM.
pub fn load_all(filelist: &[String]) -> Result<Fluxes> {
    let mut per_file: Vec<NamedLazy> = Vec::with_capacity(filelist.len());
    for path in filelist {
        eprintln!("scan: {}", path);
        let base = scan_base(path)?;
        // La présence de CommandRaw est stable sur tout le fichier.
        let has_cmdraw = base.clone().limit(0).collect()?.column("CommandRaw").is_ok();
        per_file.push(NamedLazy {
            ssh: protocol_select(base.clone(), "SSH", COLSSH, has_cmdraw),
            http: protocol_select(base.clone(), "HTTP", COLHTTP, has_cmdraw),
            tcp: protocol_select(base.clone(), "TCP", COLTCP, has_cmdraw),
            tel: protocol_select(base, "TELNET", COLTELL, has_cmdraw),
        });
    }

    let args = UnionArgs {
        rechunk: false,
        parallel: false,
        ..Default::default()
    };
    let concatp = |v: Vec<LazyFrame>| -> Result<LazyFrame> {
        if v.is_empty() {
            // aucune ligne -> frame vide au schéma voulu (ne devrait pas arriver).
            anyhow::bail!("aucune frame à concaténer");
        }
        Ok(concat(&v, args.clone())?)
    };
    let dedup = |lf: LazyFrame, proto: &str| -> Result<LazyFrame> {
        let subset = dedup_subset(proto);
        let t0 = std::time::Instant::now();
        let out = lf
            .unique(
                Some(by_name(subset.iter().map(|c| *c), true, false)),
                UniqueKeepStrategy::First,
            );
        // on ne collecte pas ici : la dédup reste lazy (appliquée par chaque consommateur).
        eprintln!(
            "  construit flux {} (dédup lazy) en {:?}",
            proto,
            t0.elapsed()
        );
        Ok(out)
    };

    let ss = concatp(per_file.iter().map(|n| n.ssh.clone()).collect())?;
    let hh = concatp(per_file.iter().map(|n| n.http.clone()).collect())?;
    let tt = concatp(per_file.iter().map(|n| n.tcp.clone()).collect())?;
    let ee = concatp(per_file.iter().map(|n| n.tel.clone()).collect())?;

    let ssh = dedup(ss, "SSH")?;
    let http = dedup(hh, "HTTP")?;
    let tcp = dedup(tt, "TCP")?;
    let tel = dedup(ee, "TELNET")?;

    Ok(Fluxes { ssh, http, tcp, tel })
}

/// Les 4 frames protocole dédupliquées (lazy, streaming depuis le disque).
pub struct Fluxes {
    pub ssh: LazyFrame,
    pub http: LazyFrame,
    pub tcp: LazyFrame,
    pub tel: LazyFrame,
}

struct NamedLazy {
    ssh: LazyFrame,
    http: LazyFrame,
    tcp: LazyFrame,
    tel: LazyFrame,
}
