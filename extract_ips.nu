#!/usr/bin/env nu
# Extract all SourceIp from soc_export.json (recursive over nested tables/records),
# aggregated with polars (fast on large files).
#
# Usage:
#   nu extract_ips.nu                     # top IPs by appearance (count desc)
#   nu extract_ips.nu --top 30            # change the top-N
#   nu extract_ips.nu --list              # one distinct IP per line (for piping)
#   nu extract_ips.nu --by-set            # count per sub-set (download_commands, ...)
#   nu extract_ips.nu json/other.json     # custom input file

plugin use polars

def main [
    file: string = "json/soc_export.json",
    --top (-n): int = 15,
    --list,
    --by-set,
] {
    let d = (open $file)

    # Recursively walk tables and records, harvesting {SourceIp, from} rows.
    def collect [v: any, key: string] {
        let t = ($v | describe)
        if ($t | str starts-with "table") {
            if ($v | columns | any {|c| $c == "SourceIp"}) {
                $v | get SourceIp | each {|ip| {SourceIp: $ip, from: $key}}
            } else {
                []
            }
        } else if ($t | str starts-with "record") {
            $v | items {|k sub| collect $sub $key} | flatten
        } else {
            []
        }
    }

    let all = ($d | items {|k v| collect $v $k} | flatten | compact)
    let total = ($all | length)
    let distinct = ($all | get SourceIp | uniq | length)
    let summary = $"Total: ($total) rows | Distinct: ($distinct) IPs"

    if $list {
        print ($all | get SourceIp | uniq | sort | str join "\n")
        return
    }

    let df = ($all | polars into-df | polars collect)

    if $by_set {
        print $summary
        print "--- Appearances per sub-set ---"
        let out = ($df
            | polars get from
            | polars value-counts
            | polars sort-by count --reverse [true]
            | polars into-nu
            | to md --pretty)
        print $out
        return
    }

    print $summary
    print $"--- Top ($top) IPs by appearance ---"
    $df
        | polars get SourceIp
        | polars value-counts
        | polars sort-by count --reverse [true]
        | polars first $top
        | polars into-nu
        | to md --pretty
}