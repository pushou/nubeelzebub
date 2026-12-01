let http = (polars open "log/beelzebub.json" -t ndjson --infer-schema 5000
  | polars get event | polars unnest event
  | polars filter ((polars col Protocol) == "HTTP")
  | polars select [Description HostHTTPRequest]
  | polars group-by [Description HostHTTPRequest]
  | polars agg [(polars col Description | polars count | polars as n)]
  | polars sort-by -r [false] n  # non, tri
  | polars collect)
print "distinct (Description,Host) sur gros fichier:"
