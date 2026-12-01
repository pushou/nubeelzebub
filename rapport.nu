#!/usr/bin/env nu
# Affiche TOUTES les sections du script d'origine (main-beelzebub-ai-enhanced.nu)
# à partir des petits CSV produits par le pipeline Rust (report::run_all).
# Jamais le gros flux en nushell : Rust agrège et écrit des CSV minuscules dans json/.
# Usage : nu rapport.nu [rép-json]   (défaut ./json)

# --- charge tous les CSV une fois ---
def open_all [dir: string] {
    mut c = {}
    for f in ["summary_counts" "summary_honeypot_stats" "summary_tcp_stats" "summary_tcp_phases" "summary_tcp_attackers"
              "rpt_tcp_payloads" "rpt_mongo_counts" "rpt_mongo_kind" "rpt_mongo_first10"
              "rpt_multi_protocol" "rpt_tcp_ip_honeynets" "rpt_ssh_top10"
              "rpt_confirmed15" "rpt_confirmed10" "rpt_scores"
              "rpt_multi_channel" "rpt_http_only" "rpt_evidence_by_cmd" "rpt_crypto"
              "rpt_litellm_endpoint" "rpt_litellm_attackers" "rpt_litellm_ua" "rpt_litellm_timeline"
              "rpt_password10" "rpt_urls" "rpt_command_frequency" "rpt_first_seen"
              "rpt_dl_ssh" "rpt_dl_http" "rpt_global"] {
        if ($"($dir)/($f).csv" | path exists) {
            $c = ($c | upsert $f (open $"($dir)/($f).csv"))
        } else {
            $c = ($c | upsert $f [])
        }
    }
    $c
}

# retourne la valeur d'une clé dans summary_counts (key,value)
def count [c: record, key: string] {
    $c.summary_counts | where key == $key | first | get -o value
}

def affiche_rapport [c: record] {
    let ssh = (count $c "ssh_events")
    let http = (count $c "http_events")
    let tcp = (count $c "tcp_events")
    let tel = (count $c "telnet_events")
    let litellm = (count $c "litellm_count")

    # ── bannière de synthèse (portée du script d'origine) ──
    print "\n═══════════════════════════════════════════════"
    print "  ANALYSE CYBER — BEELZEBUB HONEYPOT (ENHANCED)"
    print "═══════════════════════════════════════════════\n"

    # ── totaux globaux (IP distinctes + fenêtre temporelle) ──
    let g = ($c.rpt_global | first)
    print "── Totaux globaux ──"
    print $"IP distinctes — union SSH HTTP TCP TELNET : ($g.distinct_ips)"
    print $"Premier enregistrement : ($g.first_seen)"
    print $"Dernier enregistrement : ($g.last_seen)"

    print $"SSH events: ($ssh)"
    print $"HTTP events: ($http)"
    print $"LiteLLM honeypot (port 4000): ($litellm) events\n"
    print $"TCP events: ($tcp)"
    print $"TELNET events: ($tel)"

    # 1) stat par type d'honeypot
    print "\n--- 🏷️  STAT PAR TYPE D'HONEYPOT (HTTP ventilé par port) ---"
    print $"  ($c.summary_honeypot_stats | length) types"
    print ($c.summary_honeypot_stats | select Honeypot Protocol Port Events UniqueIPs)

    # 2) honeynets TCP
    print "\n--- 🛰️  HONEYNETS TCP : sessions et phases ---"
    print ($c.summary_tcp_stats | select Honeypot Port Events Sessions UniqueIPs Phases FirstSeen LastSeen | table -w 300)
    print "  phases:"
    print ($c.summary_tcp_phases | rename -c { Msg: phase })

    # 3) top IP honeynets TCP
    print "\n--- 🧲 Top IP sur honeynets TCP ---"
    print ($c.summary_tcp_attackers | first 10)

    # 4) payloads TCP
    print "\n--- 📦 Payloads TCP les plus fréquents ---"
    print ($c.rpt_tcp_payloads | first 10)

    # 5) MongoDB wire-protocol
    print "\n--- 🍃 MongoDB wire-protocol (décodage CommandRaw) ---"
    print $"  (count $c 'mongo_total') trames capturées sur le honeypot MongoDB"
    print "  nature réelle du trafic reçu sur 27017:"
    print ($c.rpt_mongo_kind | sort-by n -r)
    print $"  en-têtes Mongo valides: (count $c 'mongo_valid') | anomalies de taille annoncée: (count $c 'mongo_anomalies')"
    print ($c.rpt_mongo_first10 | first 10 | select kind claimed actual is_attack SourceIp)

    # 6) multi-protocole
    print "\n--- 🕸️  Attaquants multi-protocole (TCP + SSH/HTTP/TELNET) ---"
    print $"  ($c.rpt_multi_protocol | length) IP vus sur les honeynets TCP"
    print ($c.rpt_multi_protocol | first 15)
    print "  honeynets touchés par IP:"
    print ($c.rpt_tcp_ip_honeynets | first 15)

    # 7) top 10 SSH
    print "\n--- TOP 10 IPs attaquants (SSH) ---"
    print ($c.rpt_ssh_top10 | first 10)

    # 8) compromission confirmée
    print "\n--- COMPROMISSION CONFIRMÉE — IPs ayant exécuté des commandes ---"
    print $"  ($c.rpt_confirmed15 | length) IPs identifiées"
    print ($c.rpt_confirmed15 | first 15)

    # 9) score d'intensité
    print "\n--- Score d'intensité par IP (V2 corrigée, top 20) ---"
    print ($c.rpt_scores | first 20)

    # 10) anomalies DNS
    print "\n--- Anomalies DNS (SNI vs Host mismatch) ---"
    print $"  (count $c 'dns_anomalies') anomalies"

    # 11) payloads HTTP suspects
    print "\n--- Payloads HTTP suspects ---"
    print $"  (count $c 'http_payloads') payloads"

    # 12) persistence
    print "\n--- Persistence détectée (cron) ---"
    print $"  (count $c 'cron') events"

    # 13) modifications utilisateurs
    print "\n--- Modifications utilisateurs ---"
    print $"  (count $c 'user_mod') events"

    # 14) privilege escalation
    print "\n--- Privilege escalation ---"
    print $"  (count $c 'priv_esc') events"

    # 15) modifications système
    print "\n--- Modifications système (passwd/shadow/sudoers) ---"
    print $"  (count $c 'sys_mod') events"

    # 16) reconnaissance système
    print "\n--- Reconnaissance système ---"
    print $"  (count $c 'recon') events"

    # ── nouveaux détections enhanced ──
    print "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    print "  === NOUVEAUX DÉTECTIONS ENHANCED ==="
    print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"

    # 17) compromissions confirmées
    print "\n--- ⚠️  COMPROMISSIONS CONFIRMÉES (commandes exécutées) ---"
    print $"  ($c.rpt_confirmed10 | length) attaquants ayant execute des commandes"
    print ($c.rpt_confirmed10 | first 10)

    # 18) multicanaux
    print "\n--- 🎯 Attaquants multicanaux (SSH + HTTP) — RISQUE CRITIQUE ---"
    print $"  ($c.rpt_multi_channel | length) IPs identifiees"
    print ($c.rpt_multi_channel | first 10)
    if ($c.rpt_multi_channel | length) > 0 {
        print "\n  ⚠️  Ces IPs ont attaqué à la fois SSH et HTTP — profil avancé"
    }

    # 19) scanners http-only
    print "\n--- 🔍 Scanners HTTP-only (pas d'SSH) ---"
    print $"  ($c.rpt_http_only | length) IPs"
    print ($c.rpt_http_only | first 10)

    # 20) destruction de preuves
    print "\n--- 🚨 Destruction de preuves détectée ---"
    print $"  (count $c 'evidence') tentatives  |  ($c.rpt_evidence_by_cmd | length) commandes distinctes"
    if ($c.rpt_evidence_by_cmd | length) > 0 {
        print "\n  ← Par commande identique (liste des IPs) →"
        for row in $c.rpt_evidence_by_cmd {
            print ""
            print $"  ▸ COMMANDE: ($row.ip_count) IPs uniques, ($row.events) events"
            print $"      ($row.Command)"
            print $"      IPs: ($row.unique_ips)"
        }
    }

    # 21) cryptomining
    print "\n--- ⛏️  Cryptomining détecté ---"
    print $"  (count $c 'crypto') tentatives"
    if ($c.rpt_crypto | length) > 0 {
        print ($c.rpt_crypto | first 10)
    }

    # ── LiteLLM (port 4000) ──
    print "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    print "  🤖 HONEYPOT LiteLLM (port 4000)"
    print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
    print $"  Total events: (count $c 'litellm_count')"
    print $"  Unique IPs: ($c.rpt_litellm_attackers | length)"
    if ($c.rpt_litellm_endpoint | length) > 0 {
        print "\n--- Classification par endpoint ---"
        print ($c.rpt_litellm_endpoint)
        print "\n--- Top attaquants ---"
        print ($c.rpt_litellm_attackers | first 15)
        print "\n--- User-Agents observés ---"
        print ($c.rpt_litellm_ua)
        print "\n--- Timeline (dernières 20 requêtes) ---"
        print ($c.rpt_litellm_timeline | last 20)
        print "\n  ⚠️  SURVEILLEZ: IPs compromises en SSH qui scannent aussi LiteLLM"
    } else {
        print "\n  ℹ️  Aucun événement LiteLLM détecté pour cette période"
        print "  Vérifiez: littlellm.yaml bien monté sur /data/beelzebub/config/services/http-4000.yaml"
    }

    # ── mots de passe / URLS / commandes ──
    print "\n--- 🔐 Intelligence mots de passe (TOP 10 bruts) ---"
    print ($c.rpt_password10 | first 10)
    print "\n--- 🔐 Passwords (plaintext) ---"
    print ($c.rpt_password10 | first 10 | select Password count)
    print "\n--- 📊 URLs C2 / Downloaders (top 15) ---"
    print ($c.rpt_urls | first 15)
    print "\n--- 🧾 Commandes exécutées (uniques + count, top 20) ---"
    print $"  ($c.rpt_command_frequency | length) commandes uniques"
    print ($c.rpt_command_frequency | first 20)
    print "\n--- 🕐 Premières apparitions par IP (top 15) ---"
    print ($c.rpt_first_seen | first 15)
    print "\n--- 🔓 Téléchargements SSH (wget/curl/ftp/tftp) ---"
    print $"  (count $c 'dl_ssh') events"
    print ($c.rpt_dl_ssh | first 10 | select SourceIp DateTime Detail)
    print "\n--- 🔓 Téléchargements HTTP (wget/curl/ftp/tftp) ---"
    print $"  (count $c 'dl_http') events"
    print ($c.rpt_dl_http | first 10 | select SourceIp DateTime Detail)

    print "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    print "  ✅ Export JSON SOC : json/soc_export.json"
    print "  ✅ Payloads décodés : json/decoded.json"
    print "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
}

def main [dir: string = "json"] {
    let c = (open_all $dir)
    affiche_rapport $c
}
