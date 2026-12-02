// Point d'entrée — portage Rust/polars de main-beelzebub-ai-enhanced.nu.
// Phase 1 : chargement + dédup + exports parquet des 4 flux, puis les
// agrégations honeypot_stats / tcp_stats / liteLLM / attaques par honeypot.

mod aggr;
mod decode;
mod litellm;
mod load;
mod mappings;
mod report;

use anyhow::Result;
use polars::prelude::*;

// Allocateur global mimalloc : retourne les pages à l'OS, bien meilleur RSS
// que l'allocateur GLIBC quand on turbine des centaines de millions de chaînes
// transitoires (chargement streamant HTTP). N'afecte pas les résultats.
use mimalloc::MiMalloc;
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

use crate::aggr::{honeypot_stats, tcp_attackers, tcp_phases, tcp_stats, HoneypotStat, TcpStat};
use crate::load::{filelist, filelist_latest, load_all};

fn main() -> Result<()> {
    // Arguments : [logdir] [--latest]
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut logdir = "log".to_string();
    let mut latest = false;
    for a in &args {
        if a == "--latest" {
            latest = true;
        } else {
            logdir = a.clone();
        }
    }
    let files = if latest {
        eprintln!("--latest : lecture du fichier de log le plus récent uniquement");
        filelist_latest(&logdir)?
    } else {
        filelist(&logdir)?
    };
    eprintln!("{} fichiers de log dans {}", files.len(), logdir);

    let fluxes = load_all(&files)?;
    mem_log("après load_all");
    // `flux_http` = re-scan du parquet écrit par load_all (petites projections
    // pour les agrégations HTTP) ; ssh/tcp/tel = LazyFrames sur les petites
    // frames accumulées puis dédupliquées.
    let flux_http = fluxes.http.clone();
    let flux_tcp = fluxes.tcp.clone();
    let flux_tel = fluxes.tel.clone();

    // Export parquet : flux_http déjà écrit par load_all (parquet streamé borné).
    {
        let d = flux_http
            .clone()
            .select([col("DateTime").count().alias("n")])
            .collect()?;
        eprintln!(
            "flux_http lignes={}",
            d.column("n")?.u32()?.get(0).unwrap_or(0)
        );
    }
    {
        let d = fluxes.ssh.clone().collect()?;
        eprintln!("flux_ssh lignes={}", d.height());
        write_parquet(&d, "json/flux_ssh.parquet")?;
    }
    {
        let d = flux_tcp.clone().collect()?;
        eprintln!("flux_tcp lignes={}", d.height());
        write_parquet_tcp(&d, "json/flux_tcp.parquet")?;
    }
    {
        let d = flux_tel.clone().collect()?;
        eprintln!("flux_telnet lignes={}", d.height());
        write_parquet(&d, "json/flux_telnet.parquet")?;
    }
    eprintln!("parquet flux écrits");
    mem_log("après exports parquet");

    // ── honeypot_stats : agrégé côté Rust, affiché par nushell via CSV.
    let hp = honeypot_stats(&fluxes)?;
    write_csv(&hp_frame(&hp), "json/summary_honeypot_stats.csv")?;

    // ── tcp_stats / tcp_phases / tcp_attackers : petits résumés côté Rust,
    //    affichés par nushell depuis les CSV.
    let ts = tcp_stats(&flux_tcp)?;
    write_csv(&tcp_stats_frame(&ts), "json/summary_tcp_stats.csv")?;
    let phases = tcp_phases(&flux_tcp)?;
    write_csv(&phases, "json/summary_tcp_phases.csv")?;
    let attackers = tcp_attackers(&flux_tcp, 15)?;
    write_csv(&attackers, "json/summary_tcp_attackers.csv")?;
    eprintln!("résumés CSV écrits dans json/ (affichage : nu view.nu)");

    // ── LiteLLM
    let ll = litellm::litellm_analysis(&flux_http)?;
    eprintln!(
        "litellm: key_attempts={} attack_ips={} first={} last={}",
        ll.key_attempts, ll.attack_ips, ll.first_seen, ll.last_seen
    );
    mem_log("fin");

    // ── Rapport complet (toutes les sections d'affichage du script source) :
    //    analyse agrégée → écrit des CSV minuscules dans json/.
    report::run_all(&fluxes)?;
    eprintln!("rapport: CSV d'affichage écrits (affichage : nu rapport.nu)");
    mem_log("après report::run_all");

    Ok(())
}

/// RSS courant (VmRSS) lisible depuis /proc sous Linux.
fn peak_mem_gb() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|k| k.parse::<f64>().ok())
        .map(|k| k / 1024.0 / 1024.0)
        .unwrap_or(0.0)
}

/// Pic RSS maximal atteint (VmHWM) - mesure fiable du vrai pic mémoire.
fn max_mem_gb() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|k| k.parse::<f64>().ok())
        .map(|k| k / 1024.0 / 1024.0)
        .unwrap_or(0.0)
}

fn mem_log(tag: &str) {
    eprintln!(
        "[mem] {} : actuel={:.2} Go (pic atteint {:.2} Go)",
        tag,
        peak_mem_gb(),
        max_mem_gb()
    );
}

fn write_parquet(df: &DataFrame, path: &str) -> Result<()> {
    let mut d = df.clone();
    // Recast Categorical/Enum -> Utf8 pour produire exactement le même schéma
    // (chaînes) que la référence nushell.
    let recast: Vec<PlSmallStr> = d
        .columns()
        .iter()
        .filter(|c| matches!(c.dtype(), DataType::Categorical(..) | DataType::Enum(..)))
        .map(|c| c.name().clone())
        .collect();
    if !recast.is_empty() {
        let mut lf = d.clone().lazy();
        for name in &recast {
            lf = lf.with_column(col(name.clone()).cast(DataType::String));
        }
        d = lf.collect()?;
    }
    let mut f = std::fs::File::create(path)?;
    ParquetWriter::new(&mut f).finish(&mut d)?;
    Ok(())
}

/// Écrit le parquet TCP en encodant base64 les colonnes binaires
/// Command/CommandOutput (réversible, évite le bug de rendu papergrid).
fn write_parquet_tcp(df: &DataFrame, path: &str) -> Result<()> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let mut out = df.clone();
    for c in ["Command", "CommandOutput"] {
        if let Ok(s) = out.column(c) {
            let b64: Vec<String> =
                s.str()
                    .map(|cs| {
                        let mut v = Vec::with_capacity(cs.len());
                        for i in 0..cs.len() {
                            v.push(
                                cs.get(i)
                                    .map(|x| STANDARD.encode(x))
                                    .unwrap_or_default(),
                            );
                        }
                        v
                    })
                    .unwrap_or_default();
            out.with_column(Column::new(c.into(), b64))?;
        }
    }
    write_parquet(&out, path)
}

fn write_csv(df: &DataFrame, path: &str) -> Result<()> {
    use polars::io::csv::write::CsvWriter;
    let mut f = std::fs::File::create(path)?;
    CsvWriter::new(&mut f)
        .include_header(true)
        .finish(&mut df.clone())?;
    Ok(())
}

/// hp → DataFrame colonnes conformes à la nomenclature nushell.
fn hp_frame(hp: &[HoneypotStat]) -> DataFrame {
    let honeypot: Vec<String> = hp.iter().map(|s| s.honeypot.clone()).collect();
    let protocol: Vec<String> = hp.iter().map(|s| s.protocol.clone()).collect();
    let port: Vec<String> = hp.iter().map(|s| s.port.clone()).collect();
    let events: Vec<i64> = hp.iter().map(|s| s.events).collect();
    let ips: Vec<i64> = hp.iter().map(|s| s.unique_ips).collect();
    let len = hp.len();
    DataFrame::new(len, vec![
        Column::new("Honeypot".into(), honeypot),
        Column::new("Protocol".into(), protocol),
        Column::new("Port".into(), port),
        Column::new("Events".into(), events),
        Column::new("UniqueIPs".into(), ips),
    ])
    .expect("hp frame")
}

/// ts → DataFrame colonnes conformes à la nomenclature nushell.
fn tcp_stats_frame(ts: &[TcpStat]) -> DataFrame {
    let honeypot: Vec<String> = ts.iter().map(|s| s.honeypot.clone()).collect();
    let port: Vec<String> = ts.iter().map(|s| s.port.clone()).collect();
    let events: Vec<i64> = ts.iter().map(|s| s.events).collect();
    let sessions: Vec<i64> = ts.iter().map(|s| s.sessions).collect();
    let ips: Vec<i64> = ts.iter().map(|s| s.unique_ips).collect();
    let phases: Vec<i64> = ts.iter().map(|s| s.phases).collect();
    let first: Vec<String> = ts.iter().map(|s| s.first_seen.clone()).collect();
    let last: Vec<String> = ts.iter().map(|s| s.last_seen.clone()).collect();
    let len = ts.len();
    DataFrame::new(len, vec![
        Column::new("Honeypot".into(), honeypot),
        Column::new("Port".into(), port),
        Column::new("Events".into(), events),
        Column::new("Sessions".into(), sessions),
        Column::new("UniqueIPs".into(), ips),
        Column::new("Phases".into(), phases),
        Column::new("FirstSeen".into(), first),
        Column::new("LastSeen".into(), last),
    ])
    .expect("tcp frame")
}
