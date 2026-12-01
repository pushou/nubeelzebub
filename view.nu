#!/usr/bin/env nu
# Affiche la sortie du pipeline Rust « identique au script nushell d'origine »
# (main-beelzebub-ai-enhanced.nu) à partir des résumés CSV — petits résumés,
# jamais la dataframe en nushell. Toutes les sections reproduisent le bloc
# d'affichage du script source (en-têtes, comptes, tables native nu).
# Usage : nu view.nu [rép-json]   (défaut ./json)

def main [dir: string = "json"] {
    let hp = (open $"($dir)/summary_honeypot_stats.csv")
    let ts = (open $"($dir)/summary_tcp_stats.csv")
    let ph = (open $"($dir)/summary_tcp_phases.csv")
    let at = (open $"($dir)/summary_tcp_attackers.csv")

    # ── totaux globaux (IP distinctes + première/dernière date), en tête ──
    if ($"($dir)/rpt_global.csv" | path exists) {
        let g = (open $"($dir)/rpt_global.csv" | first)
        print "── Totaux globaux ──"
        print $"IP distinctes — union SSH HTTP TCP TELNET : ($g.distinct_ips)"
        print $"Premier enregistrement : ($g.first_seen)"
        print $"Dernier enregistrement : ($g.last_seen)"
    }

    print "\n--- 🏷️  STAT PAR TYPE D'HONEYPOT (HTTP ventilé par port) ---"
    print $"  ($hp | length) types"
    print ($hp | select Honeypot Protocol Port Events UniqueIPs)

    print "\n--- 🛰️  HONEYNETS TCP : sessions et phases ---"
    print ($ts | select Honeypot Port Events Sessions UniqueIPs Phases FirstSeen LastSeen | table -w 300)
    print "  phases:"
    print ($ph | rename -c { Msg: phase })

    print "\n--- 🧲 Top IP sur honeynets TCP ---"
    print ($at | first 10)
}
