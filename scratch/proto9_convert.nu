# proto9 : modèle nukunai — conversion ndjson/gz -> parquet (lazy, 1 process séparé),
# puis analyse sur les parquet (concat diagonale lazy).
# Étape 1 seule ici : convertir chaque fichier vers log/parquet/.

let outdir = "log/parquet"
mkdir $outdir

let files = ((ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json")

for f in $files {
  let base = ($f | path basename | str replace -r '\.gz$' '')
  let target = ($outdir | path join $"($base).parquet")
  # cache : on ne reconvertit pas si le parquet est plus récent
  if ($target | path exists) {
    let src_m = ((ls $f).0.modified?)
    let dst_m = ((ls $target).0.modified?)
    if ($dst_m | is-not-empty) and ($src_m | is-not-empty) and ($dst_m >= $src_m) {
      print $"cache: ($target)"
      continue
    }
  }
  print $"conversion: ($f) -> ($target)"
  polars open $f -t ndjson --infer-schema 50000
  | try { polars get event
          | polars unnest event
          | polars with-column [(polars col HeadersMap | polars cast str | polars as HeadersMap)] }
  | polars save -t parquet $target
}
print "conversion terminée"
