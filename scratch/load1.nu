use /home/pouchou/Nextcloud/dev/dev_nushell/nubeelzebub/decodemongo.nu *
let filelist = (ls log/beelzebub.json.*.gz | get name) | append "log/beelzebub.json"
# une seule collecte par fichier -> 4 frames protocole en mémoire
def load_one [path: string] {
  let cols = ($base | polars columns)  # placeholder n'aime pas; on réouvre
  ...
}
