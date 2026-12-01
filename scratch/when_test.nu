let http = (polars open "log/beelzebub.json" -t ndjson --infer-schema 5000
  | polars get event | polars unnest event
  | polars filter ((polars col Protocol) == "HTTP")
  | polars select [Description HostHTTPRequest]
  | polars first 5
  | polars collect)
let port = ($http | polars with-column [
  (polars when ((polars col Description) | polars contains "Archive Portal") (polars lit "80")
    | polars when ((polars col Description) | polars contains "WordPress") (polars lit "81")
    | polars otherwise (polars lit "80") | polars as Port)
])
$port | polars into-nu
display name? 
