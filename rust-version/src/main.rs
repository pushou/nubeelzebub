// Point d'entrée — portage Rust/polars de main-beelzebub-ai-enhanced.nu.
// Phase 1 : chargement + dédup + exports parquet des 4 flux, puis les
// agrégations honeypot_stats / tcp_stats / liteLLM / attaques par honeypot.

mod aggr;
mod decode;
mod litellm;
mod load;
mod mappings;

use anyhow::Result;
use polars::prelude::*;

use crate::aggr::{honeypot_stats, tcp_attackers, tcp_phases, tcp_stats};
use crate::load::{filelist, load_all};

fn main() -> Result<()> {
    let logdir = std::env::args().nth(1).unwrap_or_else(|| "log".to_string());
    let files = filelist(&logdir)?;
    eprintln!("{} fichiers de log dans {}", files.len(), logdir);

    let fluxes = load_all(&files)?;
    mem_log("après load_all");
    let flux_ssh = fluxes.ssh.clone();
    let flux_http = fluxes.http.clone();
    let flux_tcp = fluxes.tcp.clone();
    let flux_tel = fluxes.tel.clone();

    // ── Export parquet des 4 flux (écrit+libère chaque flux immédiatement,
    //    encodage base64 Command/CommandOutput pour TCP afin d'éviter le crash
    //    papergrid à la relecture).
    std::fs::create_dir_all("json")?;
    {
        let d = flux_ssh.clone().collect()?;
        eprintln!("flux_ssh lignes={}", d.height());
        write_parquet(&d, "json/flux_ssh.parquet")?;
    }
    {
        // Comptage via streaming (petit), puis export parquet en streaming sink
        // : on ne matérialise jamais la frame HTTP complète en RAM.
        let n = flux_http
            .clone()
            .select([col("DateTime").count().alias("n")])
            .collect()?
            .column("n")?
            .u32()?
            .get(0)
            .unwrap_or(0);
        eprintln!("flux_http lignes={}", n);
        sink_parquet(flux_http.clone(), "json/flux_http.parquet")?;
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

    // ── honeypot_stats
    let hp = honeypot_stats(&fluxes)?;
    eprintln!("honeypot_stats: {} types", hp.len());
    for s in &hp {
        eprintln!("  {} | {} | {} | events={} | ips={}",
            s.honeypot, s.protocol, s.port, s.events, s.unique_ips);
    }

    // ── tcp_stats / tcp_phases / tcp_attackers
    let ts = tcp_stats(&flux_tcp)?;
    eprintln!("tcp_stats: {} honeynets", ts.len());
    for s in &ts {
        eprintln!("  {} | {} | events={} sessions={} ips={} phases={}",
            s.honeypot, s.port, s.events, s.sessions, s.unique_ips, s.phases);
    }
    let phases = tcp_phases(&flux_tcp)?;
    eprintln!("tcp_phases:");
    print_df(&phases);
    let attackers = tcp_attackers(&flux_tcp, 15)?;
    eprintln!("tcp_attackers top15:");
    print_df(&attackers);

    // ── LiteLLM
    let ll = litellm::litellm_analysis(&flux_http)?;
    eprintln!(
        "litellm: key_attempts={} attack_ips={} first={} last={}",
        ll.key_attempts, ll.attack_ips, ll.first_seen, ll.last_seen
    );
    mem_log("fin");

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

/// Export parquet d'un flux lazy via le moteur streaming (pas de matérialisation
/// complète en RAM), comme nushell.
fn sink_parquet(lf: LazyFrame, path: &str) -> anyhow::Result<()> {
    let dest = SinkDestination::File {
        target: SinkTarget::Path(PlRefPath::new(path.to_string())),
    };
    let lf = lf.sink(dest, FileWriteFormat::Parquet(Arc::new(ParquetWriteOptions::default())), UnifiedSinkArgs::default())?;
    lf.collect_with_engine(Engine::Streaming)?;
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

fn print_df(df: &DataFrame) {
    eprintln!("{:?}", df);
}
