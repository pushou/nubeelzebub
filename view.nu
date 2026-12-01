#!/usr/bin/env nu
# Affiche les résumés calculés par le pipeline Rust (CSV) à la façon du
# script nushell d'origine, mais SANS recalculer le gros flux : le Rust fait
# tout l'agrégat et n'écrit que des CSV minuscules (résumé, pas dataframe).
# Usage : nu view.nu [rép-json]   (défaut ./json)

def main [dir: string = "json"] {
    let hp = (open $"($dir)/summary_honeypot_stats.csv")
    let ts = (open $"($dir)/summary_tcp_stats.csv")
    let ph = (open $"($dir)/summary_tcp_phases.csv")
    let at = (open $"($dir)/summary_tcp_attackers.csv")

    print "--- 🏷️  STAT PAR TYPE D'HONEYPOT (HTTP ventilé par port) ---"
    print $"  ($hp | length) types"
    print ($hp | select Honeypot Protocol Port Events UniqueIPs)

    print ""
    print "--- 🛰️  HONEYNETS TCP : sessions et phases ---"
    print ($ts | select Honeypot Port Events Sessions UniqueIPs Phases FirstSeen LastSeen | table -w 260)
    print "  phases:"
    print $ph

    print ""
    print "--- 🧲 Top IP sur honeynets TCP ---"
    print ($at | first 10)
}
