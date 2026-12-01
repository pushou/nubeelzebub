// Agrégations honeypot / TCP / LiteLLM portées depuis le script nushell.
// Analyses en polars lazy, petits résultats matérialisés en Rust.

use anyhow::Result;
use polars::prelude::*;

use crate::load::Fluxes;
use crate::mappings::{honeypot_names, tcp_honeypot_of};

fn desc_port_expr(desc_col: Expr) -> Expr {
    when(desc_col.clone().str().contains(lit("Apache Directory Listing Maze"), false))
        .then(lit("8888"))
        .when(desc_col.clone().str().contains(lit("Archive Portal"), false))
        .then(lit("80"))
        .when(desc_col.clone().str().contains(lit("WordPress"), false))
        .then(lit("81"))
        .when(desc_col.clone().str().contains(lit("LiteLLM"), false))
        .then(lit("4000"))
        .when(desc_col.clone().str().contains(lit("Docker"), false))
        .then(lit("2375"))
        .when(desc_col.clone().str().contains(lit("Ollama"), false))
        .then(lit("11434"))
        .when(desc_col.clone().str().contains(lit("Apache 401"), false))
        .then(lit("8080"))
        .when(desc_col.clone().str().contains(lit("HTTP method example"), false))
        .then(lit("8081"))
        .when(desc_col.clone().str().contains(lit("MCP"), false))
        .then(lit("8000"))
        .otherwise(lit("80"))
}

/// accède à la i-ème valeur chaîne d'une colonne de la frame.
fn cstr(col: &Column, i: usize) -> String {
    col.get(i)
        .ok()
        .and_then(|av| av.extract_str().map(|s| s.to_string()))
        .unwrap_or_default()
}

/// accède à la i-ème valeur entière d'une colonne.
fn cint(col: &Column, i: usize) -> i64 {
    col.get(i)
        .ok()
        .and_then(|av| av.extract::<i64>())
        .unwrap_or(0)
}

/// Résultat honeypot_stats fusionné (http agg + petits protocoles).
pub struct HoneypotStat {
    pub honeypot: String,
    pub protocol: String,
    pub port: String,
    pub events: i64,
    pub unique_ips: i64,
}

/// http_agg : agrégation polars par Port (from Description).
fn http_agg(http: &LazyFrame) -> Result<Vec<HoneypotStat>> {
    let df = http
        .clone()
        .with_column(desc_port_expr(col("Description")).alias("Port"))
        .select([col("Port"), col("SourceIp")])
        .group_by([col("Port")])
        .agg([
            col("SourceIp").count().alias("Events"),
            col("SourceIp").n_unique().alias("UniqueIPs"),
        ])
        .collect()?;
    let ports = df.column("Port")?;
    let ev = df.column("Events")?;
    let uq = df.column("UniqueIPs")?;
    let mut out = Vec::new();
    for i in 0..df.height() {
        out.push(HoneypotStat {
            honeypot: "HTTP".into(),
            protocol: "HTTP".into(),
            port: cstr(ports, i),
            events: cint(ev, i),
            unique_ips: cint(uq, i),
        });
    }
    Ok(out)
}

fn count_events(ip_col: &Column) -> (i64, i64) {
    let mut set = std::collections::HashSet::new();
    let mut n = 0i64;
    for i in 0..ip_col.len() {
        n += 1;
        let s = cstr(ip_col, i);
        if !s.is_empty() {
            set.insert(s);
        }
    }
    (n, set.len() as i64)
}

/// small_hp : SSH/TELNET/TCP agrégés (frames minuscules).
fn small_hp(flux: &Fluxes) -> Result<Vec<HoneypotStat>> {
    let mut out: Vec<HoneypotStat> = Vec::new();
    let ssh_df = flux.ssh.clone().collect()?;
    let (ev, uq) = count_events(ssh_df.column("SourceIp")?);
    out.push(HoneypotStat {
        honeypot: "SSH".into(),
        protocol: "SSH".into(),
        port: "22".into(),
        events: ev,
        unique_ips: uq,
    });
    let tel_df = flux.tel.clone().collect()?;
    let (ev, uq) = count_events(tel_df.column("SourceIp")?);
    out.push(HoneypotStat {
        honeypot: "TELNET".into(),
        protocol: "TELNET".into(),
        port: "23".into(),
        events: ev,
        unique_ips: uq,
    });
    let tcp_df = flux
        .tcp
        .clone()
        .filter(col("Description").neq(lit("")))
        .select([col("Description"), col("SourceIp")])
        .collect()?;
    let desc = tcp_df.column("Description")?;
    let src = tcp_df.column("SourceIp")?;
    let mut map: std::collections::HashMap<String, (i64, std::collections::HashSet<String>)> =
        std::collections::HashMap::new();
    for i in 0..tcp_df.height() {
        let d = cstr(desc, i);
        if d.is_empty() {
            continue;
        }
        let hp = tcp_honeypot_of(&d);
        let key = format!("{}::{}", hp[0], hp[1]);
        let e = map.entry(key).or_insert((0, std::collections::HashSet::new()));
        e.0 += 1;
        let s = cstr(src, i);
        if !s.is_empty() {
            e.1.insert(s);
        }
    }
    for (k, (ev, ips)) in &map {
        let parts: Vec<&str> = k.split("::").collect();
        out.push(HoneypotStat {
            honeypot: parts[0].into(),
            protocol: parts[0].into(),
            port: parts[1].into(),
            events: *ev,
            unique_ips: ips.len() as i64,
        });
    }
    Ok(out)
}

/// honeypot_stats fusionné : http + small, nommage canonique, tri.
pub fn honeypot_stats(flux: &Fluxes) -> Result<Vec<HoneypotStat>> {
    let mut all = http_agg(&flux.http)?;
    all.append(&mut small_hp(flux)?);
    let names = honeypot_names();
    for s in &mut all {
        s.honeypot = names
            .get(s.port.as_str())
            .map(|n| n.to_string())
            .unwrap_or_else(|| "HTTP/Web".into());
    }
    all.sort_by(|a, b| b.events.cmp(&a.events));
    Ok(all)
}

fn sort_desc(by: Expr) -> SortMultipleOptions {
    let mut o = SortMultipleOptions::new();
    o = o.with_order_descending(true);
    o.maintain_order = false;
    let _ = by;
    o
}

fn group_agg_group_by(df: LazyFrame, key: &str) -> LazyFrame {
    df.group_by([col(key)])
        .agg([col(key).count().alias("count")])
        .sort_by_exprs(vec![col("count")], sort_desc(col("count")))
}

/// tcp_stats : par honeynet (Description).
pub struct TcpStat {
    pub honeypot: String,
    pub port: String,
    #[allow(dead_code)] pub protocol: String,
    pub events: i64,
    pub sessions: i64,
    pub unique_ips: i64,
    pub phases: i64,
    #[allow(dead_code)] pub first_seen: String,
    #[allow(dead_code)] pub last_seen: String,
}

pub fn tcp_stats(tcp: &LazyFrame) -> Result<Vec<TcpStat>> {
    let df = tcp
        .clone()
        .filter(col("Description").neq(lit("")))
        .group_by([col("Description")])
        .agg([
            col("ID").count().alias("Events"),
            col("ID").n_unique().alias("Sessions"),
            col("SourceIp").n_unique().alias("UniqueIPs"),
            col("Msg").n_unique().alias("Phases"),
            col("DateTime").min().alias("FirstSeen"),
            col("DateTime").max().alias("LastSeen"),
        ])
        .sort_by_exprs(vec![col("Events")], sort_desc(col("Events")))
        .collect()?;
    let desc = df.column("Description")?;
    let ev = df.column("Events")?;
    let ss = df.column("Sessions")?;
    let uq = df.column("UniqueIPs")?;
    let ph = df.column("Phases")?;
    let first = df.column("FirstSeen")?;
    let last = df.column("LastSeen")?;
    let mut out = Vec::new();
    for i in 0..df.height() {
        let d = cstr(desc, i);
        let hp = tcp_honeypot_of(&d);
        out.push(TcpStat {
            honeypot: hp[0].into(),
            port: hp[1].into(),
            protocol: "TCP".into(),
            events: cint(ev, i),
            sessions: cint(ss, i),
            unique_ips: cint(uq, i),
            phases: cint(ph, i),
            first_seen: cstr(first, i),
            last_seen: cstr(last, i),
        });
    }
    Ok(out)
}

/// tcp_phases : group_by Msg + count.
pub fn tcp_phases(tcp: &LazyFrame) -> Result<DataFrame> {
    Ok(group_agg_group_by(tcp.clone(), "Msg").collect()?)
}

/// tcp_attackers : top IP par count sur honeynets TCP.
pub fn tcp_attackers(tcp: &LazyFrame, limit: usize) -> Result<DataFrame> {
    let src = tcp
        .clone()
        .filter(col("SourceIp").neq(lit("")))
        .select([col("SourceIp")])
        .collect()?;
    Ok(group_agg_group_by(src.lazy(), "SourceIp")
        .limit(u32::try_from(limit)?)
        .collect()?)
}
