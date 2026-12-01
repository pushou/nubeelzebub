// Portage de TOUTES les sections d'affichage du script nushell d'origine
// (main-beelzebub-ai-enhanced.nu). Chaque analyse produit une toute petite
// table résultat (jamais le gros flux en nushell) écrite en CSV dans json/,
// que le script nushell rapport.nu lit et affiche en tables native nu.
//
// Fidélité polars/nushell :
//  - `polars contains` = `str_contains` LITTERAL (pas regex) → on utilise
//    .str().contains(lit(pat), true).
//  - champs absents = "" (modèle load.rs) ; `is-not-null` → != "".

use anyhow::Result;
use polars::prelude::*;

use crate::load::Fluxes;

/// accès chaîne i-ème.
fn cstr(col: &Column, i: usize) -> String {
    col.get(i)
        .ok()
        .and_then(|av| av.extract_str().map(|s| s.to_string()))
        .unwrap_or_default()
}

/// accès entier i-ème.
fn cint(col: &Column, i: usize) -> i64 {
    col.get(i)
        .ok()
        .and_then(|av| av.extract::<i64>())
        .unwrap_or(0)
}

fn write_csv(df: &DataFrame, path: &str) -> Result<()> {
    use polars::io::csv::write::CsvWriter;
    let mut f = std::fs::File::create(path)?;
    CsvWriter::new(&mut f)
        .include_header(true)
        .finish(&mut df.clone())?;
    Ok(())
}
fn write_csv_quote(df: &DataFrame, path: &str) -> Result<()> {
    use polars::io::csv::write::{CsvWriter, QuoteStyle};
    let mut f = std::fs::File::create(path)?;
    CsvWriter::new(&mut f)
        .include_header(true)
        .with_quote_style(QuoteStyle::Always)
        .finish(&mut df.clone())?;
    Ok(())
}

/// frame 2 colonnes générique (colname, count) à partir d'un value_counts trié desc.
fn vc(df: &DataFrame, name: &str, count: &str) -> DataFrame {
    let vals: Vec<String> = (0..df.height()).map(|i| cstr(df.column(name).unwrap(), i)).collect();
    let cnt: Vec<i64> = (0..df.height()).map(|i| cint(df.column(count).unwrap(), i)).collect();
    DataFrame::new(
        df.height(),
        vec![Column::new(name.into(), vals), Column::new(count.into(), cnt)],
    )
    .expect("vc")
}

/// agrège lazy (name,count) trié desc. `count()` polars génère [on, "count"].
fn vc_lazy_count(lf: &LazyFrame, on: &str) -> Result<DataFrame> {
    let lf = lf.clone().select([col(on)]);
    let mut v = lf
        .group_by([col(on)])
        .agg([col(on).count().alias("count")])
        .sort_by_exprs(
            vec![col("count")],
            SortMultipleOptions::default().with_order_descending(true),
        )
        .collect()?;
    let _ = &mut v;
    Ok(v)
}

/// 1) SSH / HTTP / TCP / TELNET counts + LiteLLM résumés → summary_counts.csv
pub fn summary_counts(flux: &Fluxes) -> Result<()> {
    let ssh = flux.ssh.clone().select([col("SourceIp").count().alias("n")]).collect()?;
    let http = flux.http.clone().select([col("SourceIp").count().alias("n")]).collect()?;
    let tcp = flux.tcp.clone().select([col("SourceIp").count().alias("n")]).collect()?;
    let tel = flux.tel.clone().select([col("SourceIp").count().alias("n")]).collect()?;
    let ssh_n = cint(ssh.column("n")?, 0);
    let http_n = cint(http.column("n")?, 0);
    let tcp_n = cint(tcp.column("n")?, 0);
    let tel_n = cint(tel.column("n")?, 0);

    // LiteLLM : requêtes /v1/ ou Headers contient "litellm".
    let lt = flux
        .http
        .clone()
        .filter(
            col("RequestURI")
                .str()
                .contains(lit("/v1/"), true)
                .or(col("Headers").str().contains(lit("litellm"), true)),
        )
        .select([col("SourceIp")])
        .collect()?;
    let lt_n = lt.height() as i64;
    let mut ips = std::collections::HashSet::new();
    for i in 0..lt.height() {
        let s = cstr(lt.column("SourceIp")?, i);
        if !s.is_empty() {
            ips.insert(s);
        }
    }

    let keys = [
        "ssh_events",
        "http_events",
        "tcp_events",
        "telnet_events",
        "litellm_count",
        "litellm_unique_ips",
    ];
    let vals = [ssh_n, http_n, tcp_n, tel_n, lt_n, ips.len() as i64];
    let df = DataFrame::new(
        keys.len(),
        vec![
            Column::new("key".into(), keys.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
            Column::new("value".into(), vals.to_vec()),
        ],
    )?;
    write_csv(&df, "json/summary_counts.csv")
}

/// α) Payloads TCP les plus fréquents (Command != "", top).
/// On assainit chaque payload avant écriture : les caractères de contrôle
/// (\0, ESC, CR/LF, onglets) et les espaces multiples cassent les bordures de
/// la table nushell ("léger décalage").
pub fn tcp_payloads(flux: &Fluxes, limit: usize) -> Result<()> {
    fn clean(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut prev_ws = false;
        for c in s.chars() {
            if c.is_control() {
                continue;
            }
            if c.is_whitespace() {
                if !prev_ws {
                    out.push(' ');
                }
                prev_ws = true;
                continue;
            }
            prev_ws = false;
            out.push(c);
        }
        out.trim().to_string()
    }
    let lf = flux
        .tcp
        .clone()
        .filter(col("Command").neq(lit("")))
        .select([col("Command")]);
    let mut v = lf
        .group_by([col("Command")])
        .agg([col("Command").count().alias("count")])
        .sort_by_exprs(
            vec![col("count")],
            SortMultipleOptions::default().with_order_descending(true),
        )
        .collect()?;
    if v.height() > limit {
        v = v.slice(0, limit);
    }
    let cmd = v.column("Command")?;
    let cnt = v.column("count")?;
    let mut vals: Vec<String> = Vec::with_capacity(v.height());
    let mut counts: Vec<i64> = Vec::with_capacity(v.height());
    for i in 0..v.height() {
        vals.push(clean(&cstr(cmd, i)));
        counts.push(cint(cnt, i));
    }
    let out = DataFrame::new(
        v.height(),
        vec![
            Column::new("Command".into(), vals),
            Column::new("count".into(), counts),
        ],
    )?;
    write_csv(&out, "json/rpt_tcp_payloads.csv")
}

/// β) MongoDB wire-protocol : décodage CommandRaw.
pub fn mongo_analysis(flux: &Fluxes) -> Result<()> {
    let df = flux
        .tcp
        .clone()
        .filter(col("Description").eq(lit("MongoDB 4.4.0")))
        .select([col("DateTime"), col("SourceIp"), col("ID"), col("Msg"), col("CommandRaw")])
        .collect()?;
    let dt = df.column("DateTime")?;
    let src = df.column("SourceIp")?;
    let raw = df.column("CommandRaw")?;

    let mut kinds: std::collections::BTreeMap<String, i64> = Default::default();
    let mut rows10: Vec<(String, u64, u64, bool, String)> = Vec::new();
    let mut valid = 0i64;
    let mut anom = 0i64;
    let total = df.height() as i64;
    for i in 0..df.height() {
        let raw_s = cstr(raw, i);
        if raw_s.is_empty() {
            continue;
        }
        let d = crate::decode::decode_command(&raw_s);
        *kinds.entry(d.kind.clone()).or_insert(0) += 1;
        if d.valid_op {
            valid += 1;
        }
        if d.is_attack {
            anom += 1;
        }
        if rows10.len() < 10 {
            rows10.push((d.kind.clone(), d.claimed, d.actual, d.is_attack, cstr(src, i)));
        }
        // (dt unused mais aligné sur l'index)
        let _ = cstr(dt, i);
    }
    // table kind,n triée par n desc
    let mut kv: Vec<(String, i64)> = kinds.into_iter().collect();
    kv.sort_by(|a, b| b.1.cmp(&a.1));
    let kinddf = DataFrame::new(
        kv.len(),
        vec![
            Column::new("kind".into(), kv.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("n".into(), kv.iter().map(|x| x.1).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&kinddf, "json/rpt_mongo_kind.csv")?;

    let f10 = DataFrame::new(
        rows10.len(),
        vec![
            Column::new("kind".into(), rows10.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new(
                "claimed".into(),
                rows10.iter().map(|x| x.1 as i64).collect::<Vec<_>>(),
            ),
            Column::new(
                "actual".into(),
                rows10.iter().map(|x| x.2 as i64).collect::<Vec<_>>(),
            ),
            Column::new(
                "is_attack".into(),
                rows10.iter().map(|x| x.3.to_string()).collect::<Vec<_>>(),
            ),
            Column::new("SourceIp".into(), rows10.iter().map(|x| x.4.clone()).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&f10, "json/rpt_mongo_first10.csv")?;

    let meta = DataFrame::new(
        3,
        vec![
            Column::new(
                "key".into(),
                vec!["mongo_total".to_string(), "mongo_valid".to_string(), "mongo_anomalies".to_string()],
            ),
            Column::new("value".into(), vec![total as i64, valid as i64, anom as i64]),
        ],
    )?;
    write_csv(&meta, "json/rpt_mongo_counts.csv")
}

/// γ) multi_protocol_attackers + tcp_ip_honeynets (TCP + SSH/HTTP/TELNET per-IP).
pub fn multi_protocol(flux: &Fluxes) -> Result<()> {
    // per-ip counts de chaque protocole (agrégation lazy → petit résultat).
    fn ipcount(lf: &LazyFrame, empty_col: Option<&str>) -> Result<std::collections::HashMap<String, i64>> {
        let src = match empty_col {
            Some(c) => lf.clone().filter(col(c).neq(lit(""))).select([col("SourceIp")]),
            None => lf.clone().select([col("SourceIp")]),
        };
        let df = src
            .group_by([col("SourceIp")])
            .agg([col("SourceIp").count().alias("n")])
            .collect()?;
        let c = df.column("SourceIp")?;
        let n = df.column("n")?;
        let mut m = std::collections::HashMap::new();
        for i in 0..c.len() {
            let s = cstr(c, i);
            if !s.is_empty() {
                m.insert(s, cint(n, i));
            }
        }
        Ok(m)
    }
    let ssh = ipcount(&flux.ssh, None)?;
    let http = ipcount(&flux.http, None)?;
    let tel = ipcount(&flux.tel, None)?;
    // nombre d'événements TCP par IP (map dédupliquée).
    let tcp = ipcount(&flux.tcp, Some("SourceIp"))?;

    // On itère sur les IP uniques vues sur les honeynets TCP : une ligne par IP,
    // pas par événement (sinon duplication des lignes en sortie).
    let mut ips: Vec<&String> = tcp.keys().collect();
    ips.sort();
    let mut rows: Vec<(String, i64, i64, i64, i64, i64, String)> = Vec::new();
    for ip in ips {
        let tcpn = *tcp.get(ip).unwrap_or(&0);
        let s = *ssh.get(ip).unwrap_or(&0);
        let h = *http.get(ip).unwrap_or(&0);
        let t = *tel.get(ip).unwrap_or(&0);
        // nproto = nombre de protocoles où l'IP a > 0 événements
        let mut nproto = 0;
        if s > 0 {
            nproto += 1;
        }
        if h > 0 {
            nproto += 1;
        }
        if tcpn > 0 {
            nproto += 1;
        }
        if t > 0 {
            nproto += 1;
        }
        let risk = if nproto >= 3 {
            "CRITICAL — multi-protocole".to_string()
        } else if nproto == 2 {
            "HIGH — 2 protocoles".to_string()
        } else {
            "MEDIUM — honeynets TCP only".to_string()
        };
        rows.push((ip.clone(), tcpn, s, h, t, nproto, risk));
    }
    rows.sort_by(|a, b| (b.5, b.1).cmp(&(a.5, a.1)));
    if rows.len() > 15 {
        rows.truncate(15);
    }
    let df = DataFrame::new(
        rows.len(),
        vec![
            Column::new("SourceIp".into(), rows.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("tcp_events".into(), rows.iter().map(|x| x.1).collect::<Vec<_>>()),
            Column::new("ssh_events".into(), rows.iter().map(|x| x.2).collect::<Vec<_>>()),
            Column::new("http_events".into(), rows.iter().map(|x| x.3).collect::<Vec<_>>()),
            Column::new("telnet_events".into(), rows.iter().map(|x| x.4).collect::<Vec<_>>()),
            Column::new("protocols".into(), rows.iter().map(|x| x.5).collect::<Vec<_>>()),
            Column::new("risk_level".into(), rows.iter().map(|x| x.6.clone()).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&df, "json/rpt_multi_protocol.csv")?;

    // tcp_ip_honeynets : nombre de Description distinctes touchées par IP (top20).
    let hdf = flux
        .tcp
        .clone()
        .filter(col("SourceIp").neq(lit("")).and(col("Description").neq(lit(""))))
        .select([col("SourceIp"), col("Description")])
        .unique(None, UniqueKeepStrategy::First)
        .collect()?;
    let hs = hdf.column("SourceIp")?;
    let hd = hdf.column("Description")?;
    let mut hm: std::collections::HashMap<String, i64> = Default::default();
    for i in 0..hdf.height() {
        let ip = cstr(hs, i);
        let d = cstr(hd, i);
        if !ip.is_empty() && !d.is_empty() {
            *hm.entry(ip).or_insert(0) += 1;
        }
    }
    let mut hrows: Vec<(String, i64)> = hm.into_iter().collect();
    hrows.sort_by(|a, b| b.1.cmp(&a.1));
    if hrows.len() > 20 {
        hrows.truncate(20);
    }
    let hn = DataFrame::new(
        hrows.len(),
        vec![
            Column::new("SourceIp".into(), hrows.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("honeynets_touches".into(), hrows.iter().map(|x| x.1).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&hn, "json/rpt_tcp_ip_honeynets.csv")
}

/// δ) TOP 10 IPs attaquants (SSH).
pub fn ssh_top10(flux: &Fluxes) -> Result<()> {
    let mut v = vc_lazy_count(&flux.ssh, "SourceIp")?;
    if v.height() > 10 {
        v = v.slice(0, 10);
    }
    write_csv_quote(&vc(&v, "SourceIp", "count"), "json/rpt_ssh_top10.csv")
}

/// ε) COMPROMISSION CONFIRMÉE : SourceIp,User uniques avec commande non vide.
pub fn confirmed(flux: &Fluxes) -> Result<()> {
    let df = flux
        .ssh
        .clone()
        .filter(col("Command").neq(lit("")))
        .select([col("SourceIp"), col("User")])
        .unique(None, UniqueKeepStrategy::First)
        .collect()?;
    let mut d15 = df.clone();
    if d15.height() > 15 {
        d15 = d15.slice(0, 15);
    }
    write_csv(&d15, "json/rpt_confirmed15.csv")?;
    let mut d10 = df.clone();
    if d10.height() > 10 {
        d10 = d10.slice(0, 10);
    }
    write_csv(&d10, "json/rpt_confirmed10.csv")
}

/// ζ) multi_channel + http_only (SSH ∩ HTTP / HTTP-only), + counts.
pub fn channel(cx: &Fluxes) -> Result<()> {
    fn vcmap(lf: &LazyFrame) -> Result<(std::collections::HashSet<String>, std::collections::HashMap<String, i64>)> {
        let df = lf
            .clone()
            .select([col("SourceIp")])
            .group_by([col("SourceIp")])
            .agg([col("SourceIp").count().alias("n")])
            .collect()?;
        let c = df.column("SourceIp")?;
        let n = df.column("n")?;
        let mut set = std::collections::HashSet::new();
        let mut m = std::collections::HashMap::new();
        for i in 0..c.len() {
            let v = cstr(c, i);
            if !v.is_empty() {
                set.insert(v.clone());
                m.insert(v, cint(n, i));
            }
        }
        Ok((set, m))
    }
    let (ssh_s, ssh_c) = vcmap(&cx.ssh)?;
    let (http_s, http_c) = vcmap(&cx.http)?;

    // multi_channel : boucle ips SSH, present aussi en HTTP.
    let mut mc: Vec<(String, i64, i64)> = Vec::new();
    for ip in &ssh_s {
        if http_s.contains(ip) {
            let sc = *ssh_c.get(ip).unwrap_or(&0);
            let hc = *http_c.get(ip).unwrap_or(&0);
            mc.push((ip.clone(), sc, hc));
        }
    }
    mc.sort_by(|a, b| b.2.cmp(&a.2));
    let mc_n = mc.len() as i64;
    let mcdf = DataFrame::new(
        mc.len(),
        vec![
            Column::new("SourceIp".into(), mc.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("ssh_events".into(), mc.iter().map(|x| x.1).collect::<Vec<_>>()),
            Column::new("http_events".into(), mc.iter().map(|x| x.2).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&mcdf, "json/rpt_multi_channel.csv")?;

    // http_only : boucle ips HTTP, absent de SSH.
    let mut ho: Vec<(String, i64)> = Vec::new();
    for ip in &http_s {
        if !ssh_s.contains(ip) {
            let hc = *http_c.get(ip).unwrap_or(&0);
            ho.push((ip.clone(), hc));
        }
    }
    ho.sort_by(|a, b| b.1.cmp(&a.1));
    let ho_n = ho.len() as i64;
    let hodf = DataFrame::new(
        ho.len(),
        vec![
            Column::new("SourceIp".into(), ho.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("http_events".into(), ho.iter().map(|x| x.1).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&hodf, "json/rpt_http_only.csv")?;

    // counts → dans summary_counts_extra
    append_count("multi_channel", mc_n)?;
    append_count("http_only", ho_n)
}

/// ajoute une paire key,value au fichier summary_counts.csv (fusion simple).
fn append_count(key: &str, val: i64) -> Result<()> {
    let mut rows = vec![(key.to_string(), val)];
    if let Ok(text) = std::fs::read_to_string("json/summary_counts.csv") {
        let mut lines = text.lines();
        lines.next(); // header
        for l in lines {
            let l = l.trim();
            if l.is_empty() {
                continue;
            }
            let mut sp = l.split(',');
            let k = sp.next().unwrap_or("").to_string();
            if k == key {
                continue;
            }
            rows.push((k, sp.next().unwrap_or("0").parse().unwrap_or(0)));
        }
    }
    rows.sort();
    let df = DataFrame::new(
        rows.len(),
        vec![
            Column::new("key".into(), rows.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("value".into(), rows.iter().map(|x| x.1).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&df, "json/summary_counts.csv")
}

/// η) Score d'intensité V2 (attaque_scores_v2) — logique nushell native sur ssh.
pub fn scores(flux: &Fluxes) -> Result<()> {
    // score_rules
    let rules: Vec<(&str, &str, i64)> = vec![
        ("download", "\\b(wget|curl|ftp|tftp)\\b", 2),
        ("priv_esc", "\\b(chmod|chown|sudo|visudo)\\b", 3),
        ("user_mgmt", "\\b(useradd|usermod|passwd|adduser)\\b", 4),
        ("persistence", "\\b(crontab|cron)\\b", 3),
        ("shell_access", "\\b(/bin/sh|/bin/bash|/dev/tcp)\\b", 5),
    ];
    let df = flux.ssh.clone().select([col("SourceIp"), col("Command")]).collect()?;
    let ips = df.column("SourceIp")?;
    let cmd = df.column("Command")?;
    // ip -> (categories set, pts sum, cats-present count)
    let mut acc: std::collections::HashMap<
        String,
        (std::collections::HashSet<&'static str>, i64, i64),
    > = Default::default();
    for r in &rules {
        let set: std::collections::HashSet<String> =
            ip_set_for_pattern(&df, ips, cmd, r.1)?;
        for ip in &set {
            let e = acc.entry(ip.clone()).or_insert((Default::default(), 0, 0));
            if e.0.insert(r.0) {
                e.1 += r.2;
                e.2 += 1;
            }
        }
    }
    let mut rows: Vec<(String, i64, String, i64)> = acc
        .into_iter()
        .map(|(ip, (cats, pts, cnt))| {
            let mut c: Vec<&str> = cats.into_iter().collect();
            c.sort();
            (ip, pts, c.join("; "), cnt)
        })
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    if rows.len() > 20 {
        rows.truncate(20);
    }
    let df = DataFrame::new(
        rows.len(),
        vec![
            Column::new("SourceIp".into(), rows.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("total_score".into(), rows.iter().map(|x| x.1).collect::<Vec<_>>()),
            Column::new("categories".into(), rows.iter().map(|x| x.2.clone()).collect::<Vec<_>>()),
            Column::new("event_count".into(), rows.iter().map(|x| x.3).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&df, "json/rpt_scores.csv")
}

fn ip_set_for_pattern(
    _df: &DataFrame,
    ips: &Column,
    cmd: &Column,
    pat: &str,
) -> Result<std::collections::HashSet<String>> {
    let mut set = std::collections::HashSet::new();
    for i in 0..ips.len() {
        let c = cstr(cmd, i);
        if c.contains(pat) {
            set.insert(cstr(ips, i));
        }
    }
    Ok(set)
}

/// θ) Anomalies DNS — count (http : SNI/Host), calculé en lazy (petit résultat).
pub fn dns_anomalies(flux: &Fluxes) -> Result<()> {
    let sni = col("TLSServerName");
    let host = col("HostHTTPRequest");
    let seen = sni
        .clone()
        .str()
        .contains(lit("google.com"), true)
        .or(host.clone().str().contains(lit("google.com"), true))
        .or(
            sni.clone().neq(host.clone())
                .and(sni.clone().neq(lit("")))
                .and(host.clone().neq(lit(""))),
        );
    let df = flux
        .http
        .clone()
        .filter(
            sni.clone()
                .neq(lit(""))
                .or(host.clone().neq(lit(""))),
        )
        .filter(seen)
        .select([col("TLSServerName").count().alias("n")])
        .collect()?;
    let n = cint(df.column("n")?, 0);
    append_count("dns_anomalies", n)
}

/// ι) Payloads HTTP suspects — count (Body lit. contains probe tokens).
pub fn http_payloads(flux: &Fluxes) -> Result<()> {
    // Fidèle au script source : `str contains` LITTÉRAL de la chaîne pipe-joinée
    // (pas une regex) → contains_literal, inoffensif si la chaîne contient des
    // métacaractères.
    let pat = "php|eval|base64_decode|shell_exec|passthru|system(|/bin/sh|/bin/bash|cmd.exe";
    let df = flux
        .http
        .clone()
        .filter(col("Body").str().contains_literal(lit(pat)))
        .select([col("Body").count().alias("n")])
        .collect()?;
    let n = cint(df.column("n")?, 0);
    append_count("http_payloads", n)
}

/// compte les lignes dont Command matche la regex (comme `polars contains`).
fn count_contains(lf: LazyFrame, pat: &str) -> Result<i64> {
    let n = lf
        .filter(col("Command").str().contains(lit(pat), false))
        .select([col("Command").count().alias("n")])
        .collect()?;
    Ok(cint(n.column("n")?, 0))
}

/// κ) compteurs SSH (persistence, user_mod, priv_esc, sys_mod, recon, crypto, evidence).
/// Chaque catégorie = filtre regex lazy (fidèle au `polars contains` du script source) + count.
pub fn ssh_counts(flux: &Fluxes) -> Result<()> {
    let pats: Vec<(&str, &str)> = vec![
        ("cron", "\\b(crontab|cron)\\b"),
        ("user_mod", "\\b(useradd|usermod|userdel|passwd|adduser|addgroup|deluser|delgroup)\\b"),
        ("priv_esc", "\\b(sudo|chmod|chown|setuid|setgid|visudo)\\b"),
        ("sys_mod", "/etc/passwd|/etc/shadow|/etc/sudoers|sshd_config|authorized_keys"),
        ("recon", "\\b(uname|whoami|ifconfig|ip addr|hostname|netstat|lsof)\\b"),
        ("crypto", "xmrig|minergate|cpuminer|coinhive|stratum|mine.php|monero|bitcoin|miner|cryptonight|kawpow"),
        ("evidence", "rm -rf|history -c|shred|wipe|srm"),
    ];
    for (k, pat) in &pats {
        let n = count_contains(flux.ssh.clone(), pat)?;
        append_count(k, n)?;
    }

    // evidence_tampering_by_cmd : filtre regex lazy → group-by commande, liste IPs.
    let ev = flux
        .ssh
        .clone()
        .filter(col("Command").str().contains(lit("rm -rf|history -c|shred|wipe|srm"), false))
        .select([col("Command"), col("SourceIp")])
        .collect()?;
    let ec = ev.column("Command")?;
    let es = ev.column("SourceIp")?;
    let mut bycmd: std::collections::HashMap<String, (std::collections::HashSet<String>, i64)> =
        Default::default();
    for i in 0..ev.height() {
        let c = cstr(ec, i);
        if c.is_empty() {
            continue;
        }
        let e = bycmd.entry(c.clone()).or_insert((Default::default(), 0));
        e.0.insert(cstr(es, i));
        e.1 += 1;
    }
    let mut erows: Vec<(String, i64, i64, String)> = bycmd
        .into_iter()
        .map(|(cmd, (ips, n))| {
            let mut v: Vec<String> = ips.into_iter().collect();
            v.sort();
            (cmd, v.len() as i64, n, v.join(", "))
        })
        .collect();
    erows.sort_by(|a, b| b.2.cmp(&a.2));
    let edf = DataFrame::new(
        erows.len(),
        vec![
            Column::new("Command".into(), erows.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("ip_count".into(), erows.iter().map(|x| x.1).collect::<Vec<_>>()),
            Column::new("events".into(), erows.iter().map(|x| x.2).collect::<Vec<_>>()),
            Column::new("unique_ips".into(), erows.iter().map(|x| x.3.clone()).collect::<Vec<_>>()),
        ],
    )?;
    write_csv_quote(&edf, "json/rpt_evidence_by_cmd.csv")?;

    // crypto full table (pour affichage si >0) : SourceIp,Command,DateTime
    let crypto_rows = flux
        .ssh
        .clone()
        .filter(col("Command").str().contains(lit("xmrig|minergate|cpuminer|coinhive|stratum|mine.php|monero|bitcoin|miner|cryptonight|kawpow"), false))
        .select([col("SourceIp"), col("Command"), col("DateTime")])
        .collect()?;
    let cr = if crypto_rows.height() > 10 {
        crypto_rows.slice(0, 10).clone()
    } else {
        crypto_rows.clone()
    };
    write_csv(&cr, "json/rpt_crypto.csv")?;
    Ok(())
}

/// λ) LiteLLM détaillé.
pub fn litellm_detailed(flux: &Fluxes) -> Result<()> {
    let df = flux
        .http
        .clone()
        .filter(
            col("RequestURI")
                .str()
                .contains(lit("/v1/"), true)
                .or(col("Headers").str().contains(lit("litellm"), true)),
        )
        .select([
            col("RequestURI"),
            col("SourceIp"),
            col("UserAgent"),
            col("HTTPMethod"),
            col("DateTime"),
        ])
        .collect()?;
    if df.height() == 0 {
        return Ok(());
    }
    // by_endpoint : group RequestURI count + unique ips, sort count desc
    let uri = df.column("RequestURI")?;
    let src = df.column("SourceIp")?;
    let mut m: std::collections::HashMap<String, (i64, std::collections::HashSet<String>)> =
        Default::default();
    for i in 0..df.height() {
        let u = cstr(uri, i);
        let e = m.entry(if u.is_empty() { "*empty*".into() } else { u }).or_insert((0, Default::default()));
        e.0 += 1;
        let s = cstr(src, i);
        if !s.is_empty() {
            e.1.insert(s);
        }
    }
    let mut erows: Vec<(String, i64, i64)> = m
        .into_iter()
        .map(|(u, (c, ips))| (u, c, ips.len() as i64))
        .collect();
    erows.sort_by(|a, b| b.1.cmp(&a.1));
    let edf = DataFrame::new(
        erows.len(),
        vec![
            Column::new("RequestURI".into(), erows.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("count".into(), erows.iter().map(|x| x.1).collect::<Vec<_>>()),
            Column::new("unique_ips".into(), erows.iter().map(|x| x.2).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&edf, "json/rpt_litellm_endpoint.csv")?;

    // attackers : value-counts SourceIp (tri desc)
    let mut at = vc_lazy_count(&df.clone().lazy(), "SourceIp")?;
    if at.height() > 15 {
        at = at.slice(0, 15);
    }
    write_csv(&vc(&at, "SourceIp", "count"), "json/rpt_litellm_attackers.csv")?;

    // user agents : value-counts UserAgent first10 (tri desc)
    let mut ua = vc_lazy_count(&df.clone().lazy(), "UserAgent")?;
    if ua.height() > 10 {
        ua = ua.slice(0, 10);
    }
    write_csv(&vc(&ua, "UserAgent", "count"), "json/rpt_litellm_ua.csv")?;

    // timeline : SourceIp RequestURI HTTPMethod DateTime trié par DateTime, last20
    let mut tl = df
        .clone()
        .sort(["DateTime"], SortMultipleOptions::default())?
        .select(["SourceIp", "RequestURI", "HTTPMethod", "DateTime"])?;
    if tl.height() > 20 {
        tl = tl.slice((tl.height() - 20) as i64, 20);
    }
    write_csv(&tl, "json/rpt_litellm_timeline.csv")
}

/// μ) mots de passe (top10), URLs C2, command_frequency, first_seen, downloads ssh/http.
pub fn misc(flux: &Fluxes) -> Result<()> {
    // password : ssh Password != "" → value-counts, top10
    let mut pw = vc_lazy_count(
        &flux.ssh.clone().filter(col("Password").neq(lit(""))).clone(),
        "Password",
    )?;
    if pw.height() > 10 {
        pw = pw.slice(0, 10);
    }
    write_csv(&vc(&pw, "Password", "count"), "json/rpt_password10.csv")?;

    // urls : ssh Command → split " " → explode → value-counts → filter scheme → sort → top15
    let cmds = flux
        .ssh
        .clone()
        .select([col("Command")])
        .collect()?;
    let c = cmds.column("Command")?;
    let mut toks: Vec<(String, i64)> = Vec::new();
    let mut map: std::collections::HashMap<String, i64> = Default::default();
    for i in 0..cmds.height() {
        let s = cstr(c, i);
        for tok in s.split(' ') {
            if tok.is_empty() {
                continue;
            }
            *map.entry(tok.to_string()).or_insert(0) += 1;
        }
    }
    for (t, n) in map {
        if t.contains("http://") || t.contains("https://") || t.contains("ftp://") || t.contains("tftp://") {
            toks.push((t, n));
        }
    }
    toks.sort_by(|a, b| b.1.cmp(&a.1));
    let urls: Vec<(String, i64)> = toks.into_iter().take(15).collect();
    let udf = DataFrame::new(
        urls.len(),
        vec![
            Column::new("Command".into(), urls.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("count".into(), urls.iter().map(|x| x.1).collect::<Vec<_>>()),
        ],
    )?;
    write_csv_quote(&udf, "json/rpt_urls.csv")?;

    // command_frequency : ssh Command != "" → token trim non vide → value-counts top20
    let cfvc = vc_lazy_count(
        &flux.ssh.clone().filter(col("Command").neq(lit(""))).clone(),
        "Command",
    )?;
    let cf2 = vc(&cfvc, "Command", "count");
    let mut cfrows: Vec<(String, i64)> = (0..cf2.height())
        .map(|i| (cstr(cf2.column("Command").unwrap(), i), cint(cf2.column("count").unwrap(), i)))
        .filter(|(s, _)| {
            let t = s.trim();
            !t.is_empty()
        })
        .collect();
    let cf_unique = cfrows.len() as i64;
    cfrows.sort_by(|a, b| b.1.cmp(&a.1));
    if cfrows.len() > 20 {
        cfrows.truncate(20);
    }
    let cfdf = DataFrame::new(
        cfrows.len(),
        vec![
            Column::new("Command".into(), cfrows.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("count".into(), cfrows.iter().map(|x| x.1).collect::<Vec<_>>()),
        ],
    )?;
    write_csv_quote(&cfdf, "json/rpt_command_frequency.csv")?;
    append_count("command_frequency_unique", cf_unique)?;

    // first_seen : ssh trié par DateTime, group SourceIp (ordre première apparition) min DateTime, top15
    let fs = flux
        .ssh
        .clone()
        .select([col("SourceIp"), col("DateTime")])
        .sort_by_exprs(vec![col("DateTime")], SortMultipleOptions::default())
        .collect()?;
    let fs_src = fs.column("SourceIp")?;
    let fs_dt = fs.column("DateTime")?;
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut ins: std::collections::HashSet<String> = Default::default();
    for i in 0..fs.height() {
        let ip = cstr(fs_src, i);
        if ip.is_empty() {
            continue;
        }
        if ins.insert(ip.clone()) {
            seen.push((ip, cstr(fs_dt, i)));
        }
    }
    seen.truncate(15);
    let fsdf = DataFrame::new(
        seen.len(),
        vec![
            Column::new("SourceIp".into(), seen.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("first_seen".into(), seen.iter().map(|x| x.1.clone()).collect::<Vec<_>>()),
        ],
    )?;
    write_csv(&fsdf, "json/rpt_first_seen.csv")?;

    // downloads SSH : Command contient wget|curl|ftp|tftp → SourceIp,DateTime,Detail
    let dlpat = "\\b(wget|curl|ftp|tftp)\\b";
    let dlssh = flux
        .ssh
        .clone()
        .filter(col("Command").str().contains(lit(dlpat), true))
        .select([col("SourceIp"), col("DateTime"), col("Command")])
        .collect()?;
    let n_ssh = dlssh.height() as i64;
    let mut dls = dlssh.clone();
    if dls.height() > 10 {
        dls = dls.slice(0, 10);
    }
    let d1 = DataFrame::new(
        dls.height(),
        vec![
            Column::new("SourceIp".into(), (0..dls.height()).map(|i| cstr(dls.column("SourceIp").unwrap(), i)).collect::<Vec<_>>()),
            Column::new("DateTime".into(), (0..dls.height()).map(|i| cstr(dls.column("DateTime").unwrap(), i)).collect::<Vec<_>>()),
            Column::new("Detail".into(), (0..dls.height()).map(|i| cstr(dls.column("Command").unwrap(), i)).collect::<Vec<_>>()),
        ],
    )?;
    write_csv_quote(&d1, "json/rpt_dl_ssh.csv")?;
    append_count("dl_ssh", n_ssh)?;

    // downloads HTTP : RequestURI ou Body contient dlpat → Detail = URI sinon Body
    let dlhttp = flux
        .http
        .clone()
        .filter(
            col("RequestURI")
                .str()
                .contains(lit(dlpat), true)
                .or(col("Body").str().contains(lit(dlpat), true)),
        )
        .select([col("SourceIp"), col("DateTime"), col("RequestURI"), col("Body")])
        .collect()?;
    let n_http = dlhttp.height() as i64;
    let hs = dlhttp.column("SourceIp")?;
    let hd = dlhttp.column("DateTime")?;
    let huri = dlhttp.column("RequestURI")?;
    let hbody = dlhttp.column("Body")?;
    let mut hrows: Vec<(String, String, String)> = Vec::new();
    for i in 0..dlhttp.height() {
        let uri = cstr(huri, i).trim().to_string();
        let detail = if !uri.is_empty() { uri } else { cstr(hbody, i).trim().to_string() };
        hrows.push((cstr(hs, i), cstr(hd, i), detail));
    }
    hrows.truncate(10);
    let d2 = DataFrame::new(
        hrows.len(),
        vec![
            Column::new("SourceIp".into(), hrows.iter().map(|x| x.0.clone()).collect::<Vec<_>>()),
            Column::new("DateTime".into(), hrows.iter().map(|x| x.1.clone()).collect::<Vec<_>>()),
            Column::new("Detail".into(), hrows.iter().map(|x| x.2.clone()).collect::<Vec<_>>()),
        ],
    )?;
    write_csv_quote(&d2, "json/rpt_dl_http.csv")?;
    append_count("dl_http", n_http)
}

/// exécute toute l'analyse → écrit tous les CSV d'affichage.
/// φ) Totaux globaux affichés en tête de rapport : IP distinctes (union des
/// 4 flux) + première/dernière date d'enregistrement → json/rpt_global.csv.
pub fn global_meta(flux: &Fluxes) -> Result<()> {
    let flows = [&flux.ssh, &flux.http, &flux.tcp, &flux.tel];
    let mut distinct: std::collections::HashSet<String> = Default::default();
    let mut first: Option<String> = None;
    let mut last: Option<String> = None;
    for lf in flows {
        let dip = lf
            .clone()
            .select([col("SourceIp")])
            .unique(None, UniqueKeepStrategy::First)
            .collect()?;
        let dc = dip.column("SourceIp")?;
        for i in 0..dc.len() {
            let s = cstr(dc, i);
            if !s.is_empty() {
                distinct.insert(s);
            }
        }
        let mm = lf
            .clone()
            .select([col("DateTime").min().alias("mn"), col("DateTime").max().alias("mx")])
            .collect()?;
        let mn = cstr(mm.column("mn")?, 0);
        let mx = cstr(mm.column("mx")?, 0);
        if !mn.is_empty() && first.as_ref().map_or(true, |f| mn.as_str() < f.as_str()) {
            first = Some(mn);
        }
        if !mx.is_empty() && last.as_ref().map_or(true, |l| mx.as_str() > l.as_str()) {
            last = Some(mx);
        }
    }
    let df = DataFrame::new(
        1,
        vec![
            Column::new("distinct_ips".into(), vec![distinct.len() as i64]),
            Column::new("first_seen".into(), vec![first.unwrap_or_default()]),
            Column::new("last_seen".into(), vec![last.unwrap_or_default()]),
        ],
    )?;
    write_csv(&df, "json/rpt_global.csv")
}

/// point d'entrée : toutes les analyses → petits CSV dans json/.
pub fn run_all(flux: &Fluxes) -> Result<()> {
    global_meta(flux)?;
    summary_counts(flux)?;
    tcp_payloads(flux, 10)?;
    mongo_analysis(flux)?;
    multi_protocol(flux)?;
    ssh_top10(flux)?;
    confirmed(flux)?;
    channel(flux)?;
    scores(flux)?;
    dns_anomalies(flux)?;
    http_payloads(flux)?;
    ssh_counts(flux)?;
    litellm_detailed(flux)?;
    misc(flux)?;
    Ok(())
}
