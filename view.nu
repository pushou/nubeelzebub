#!/usr/bin/env nu
# Affiche la sortie « identique au script nushell d'origine » à partir des
# résumés CSV écrits par le pipeline Rust (petits résumés, jamais la dataframe
# en nushell).
# honeypot_stats / tcp_stats  -> format condensé "| ... | events=N | ips=M"
# tcp_phases / tcp_attackers  -> table native nu.
# Usage : nu view.nu [rép-json]   (défaut ./json)

def main [dir: string = "json"] {
    let hp = (open $"($dir)/summary_honeypot_stats.csv")
    let ts = (open $"($dir)/summary_tcp_stats.csv")
    let ph = (open $"($dir)/summary_tcp_phases.csv")
    let at = (open $"($dir)/summary_tcp_attackers.csv")

    print $"honeypot_stats: ($hp | length) types"
    for r in $hp {
        print $"  ($r.Honeypot) | ($r.Protocol) | ($r.Port) | events=($r.Events) | ips=($r.UniqueIPs)"
    }

    print $"tcp_stats: ($ts | length) honeynets"
    for r in $ts {
        print $"  ($r.Honeypot) | ($r.Port) | events=($r.Events) sessions=($r.Sessions) ips=($r.UniqueIPs) phases=($r.Phases)"
    }

    print "tcp_phases:"
    print ($ph | table)

    print "tcp_attackers top15:"
    print ($at | table)
}
