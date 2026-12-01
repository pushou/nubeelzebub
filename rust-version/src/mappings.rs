// Portage Rust/polars de main-beelzebub-ai-enhanced.nu
// Reproduit fidèlement les sorties/export du script nushell polars.
#![allow(dead_code)]

use std::collections::HashMap;

/// Noms des honeypots HTTP/SSH par port canonique (table identique au script).
pub fn honeypot_names() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::new();
    for kv in [
        ("22", "SSH"),
        ("80", "Archive Portal (PHP decoy)"),
        ("81", "WordPress"),
        ("4000", "LiteLLM Proxy"),
        ("2375", "Docker Remote API"),
        ("11434", "Ollama"),
        ("27017", "MongoDB"),
        ("8888", "Apache Maze (directory listing)"),
        ("8080", "Apache 401"),
        ("8081", "HTTP method example"),
        ("8000", "MCP"),
        ("3389", "RDP"),
        ("1433", "MSSQL"),
        ("445", "SMB"),
        ("5900", "VNC"),
        ("6379", "Redis"),
        ("11211", "Memcached"),
        ("1883", "MQTT"),
        ("3306", "MySQL"),
        ("5432", "PostgreSQL"),
        ("389", "LDAP"),
        ("23", "TELNET"),
    ] {
        m.insert(kv.0, kv.1);
    }
    m
}

/// Nom du honeynet TCP déduit de la Description (table exacte 2026-11-28).
pub fn tcp_honeypot_of(desc: &str) -> [&str; 2] {
    match desc {
        "Windows Remote Desktop Service" => ["RDP", "3389"],
        "Microsoft SQL Server 2019" => ["MSSQL", "1433"],
        "Windows SMB File Server" => ["SMB", "445"],
        "VNC Server (RFB Protocol) with VNC Authentication credential capture" => {
            ["VNC", "5900"]
        }
        "Redis 7.0.12" => ["Redis", "6379"],
        "Memcached 1.6.17" => ["Memcached", "11211"],
        "MQTT Broker" => ["MQTT", "1883"],
        "Mysql 8.0.29" => ["MySQL", "3306"],
        "PostgreSQL 15.3" => ["PostgreSQL", "5432"],
        "Active Directory LDAP Domain Controller" => ["LDAP", "389"],
        "MongoDB 4.4.0" => ["MongoDB", "27017"],
        _ => [desc, "0"],
    }
}

/// Port d'écoute HTTP déduit de la Description (autoritaire), sinon Host.
pub fn http_port_of(desc: &str, host: &str) -> String {
    let d = desc;
    if d.contains("Apache Directory Listing Maze") {
        "8888".into()
    } else if d.contains("Archive Portal") {
        "80".into()
    } else if d.contains("WordPress") {
        "81".into()
    } else if d.contains("LiteLLM") {
        "4000".into()
    } else if d.contains("Docker") {
        "2375".into()
    } else if d.contains("Ollama") {
        "11434".into()
    } else if d.contains("Apache 401") {
        "8080".into()
    } else if d.contains("HTTP method example") {
        "8081".into()
    } else if d.contains("MCP") {
        "8000".into()
    } else {
        let h = host.trim();
        if let Some(idx) = h.find(':') {
            h[idx + 1..].trim().to_string()
        } else {
            "80".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn port_basics() {
        assert_eq!(
            http_port_of("LiteLLM Proxy", "foo:443"),
            "4000".to_string()
        );
        assert_eq!(http_port_of("x", "1.2.3.4:8080"), "8080".to_string());
        assert_eq!(http_port_of("x", "1.2.3.4"), "80".to_string());
        assert_eq!(tcp_honeypot_of("MongoDB 4.4.0")[0], "MongoDB");
    }
}
