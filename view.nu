#!/usr/bin/env nu
# Affiche la sortie « identique au script nushell d'origine » à partir des
# résumés CSV écrits par le pipeline Rust (petits résumés, jamais la dataframe
# en nushell). Toutes les sections sont rendues en tables native nu.
# Usage : nu view.nu [rép-json]   (défaut ./json)

def main [dir: string = "json"] {
    let hp = (open $"($dir)/summary_honeypot_stats.csv")
    let ts = (open $"($dir)/summary_tcp_stats.csv")
    let ph = (open $"($dir)/summary_tcp_phases.csv")
    let at = (open $"($dir)/summary_tcp_attackers.csv")

    print "honeypot_stats:"
    print ($hp | select Honeypot Protocol Port Events UniqueIPs)

    print "tcp_stats:"
    print ($ts | select Honeypot Port Events Sessions UniqueIPs Phases FirstSeen LastSeen | table -w 260)

    print "tcp_phases:"
    print ($ph | table)

    print "tcp_attackers top15:"
    print ($at | table)
}
