

# nubeelzebub

![graph command frequency](img/xan1.png)

**Nushell** scripts to analyze [Beelzebub](https://github.com/mariocandela/beelzebub) honeypot JSON outputs.

## 🛠 Prerequisites

To use these scripts, you must have the following installed and configured:

* **Nushell** with the `polars` plugin activated.
* **[Xan](https://github.com/medialab/xan)** for terminal-based graphing.
* Beelzebub JSON logs stored in `./log` in `.gz` format.

> [!IMPORTANT]
> The `slow` directory contains legacy scripts without Polars support. These are deprecated and significantly slower.
>  main_beel-variant.nu is a variant scripts (polars open command support to read  "shell expansion" and gz file)

---

## 🦀 Version Rust/polars (recommandée)

Portage Rust du pipeline Beelzebub, pensé pour les **gros volumes** de logs
honeypot (~2 Go) avec une contrainte mémoire stricte (< 6–7 Go).

- Le Rust charge chaque flux une **seule fois** (passe unique), agrège et écrit
  de **minuscules CSV** dans `./json/` — jamais les gros flux ne transitent en
  mémoire nushell.
- L'**affichage reste en nushell** (`view.nu` / `rapport.nu`), fidèle aux tables
  du script d'origine, mais sur de petits résumés.

### Lancer

```bash
./run.sh            # logs ./log → parquets + résumés CSV dans ./json
LOGDIR=/path ./run.sh
BUILD=0 ./run.sh    # ne pas reconstruire (binaire déjà à jour)
LATEST=1 ./run.sh   # analyser UNIQUEMENT le fichier de log le plus récent
./run.sh --latest   # idem, en argument de ligne de commande
```

Le binaire et `run.sh` supportent `--latest` (fichier de log le plus récent
uniquement) ; `run.sh` l'expose aussi via `LATEST=1`.

Le script : build release de `rust-version/` → exécution du binaire →
`nu view.nu` (résumés) → `nu rapport.nu` (rapport complet).

### Sorties

- **Parquets de flux** : `flux_http/ssh/tcp/telnet.parquet` + `attacks_by_honeypot.parquet`.
- **Résumés** : `summary_counts.csv` + `rpt_*.csv` (TOP IP, mots de passe,
  multi-protocole, LiteLLM, téléchargements SSH/HTTP, destruction de preuves,
  cryptomining, etc.).

Exécution mesurée sur ~2 Go de logs : **RAM max ≈ 1,2–1,5 Go**, durée ≈ 30 s.

---

## 🚀 Usage (version Nushell historique)

> La section ci-dessous décrit la version Nushell d'origine (script unique
> `main-beelzebub-ai-enhanced.nu`). La version Rust ci-dessus est plus rapide
> et plus économe en mémoire pour les gros logs.

### 1. Extract to JSON
Génère les sorties dans le répertoire `./json` :
```nushell
source main-beel.nu
```

### 2. Data Exploration

Use these commands to interactively browse the captured logs:


# Display SSH commands
$dfssh | polars into-nu | explore

# Display HTTP commands
$dfhttp | polars into-nu | explore

# Display download commands
$download_commands | polars into-nu | explore

# Display decoded Base64 commands
$decoded 

# display downloaded urls
$urls

📊 Analytics & Visualization
Most Used Commands

Extract the top 50 SSH commands and display a frequency histogram in the terminal.
Extrait de code
$dfssh
    | polars get Command
    | polars filter ((polars col Command) != '')
    | polars rename Command value
    | polars value-counts
    | polars into-nu
    | str trim --char "'"
    | sort-by -r count
    | first 50
    | to csv
    | xan hist -R

Keyword Frequency Analysis

Split commands into individual words and filter by length to identify common malicious binaries or flags.
Extrait de code

$dfssh
    | polars get Command
    | polars select (polars col Command | polars str-split " " | polars explode)
    | polars rename Command value
    | polars filter ((polars col value) != '')
    | polars filter ((polars col value | polars str-lengths) > 3)
    | polars value-counts
    | polars into-nu
    | str trim --char "'"
    | sort-by -r count
    | first 50
    | to csv
    | xan hist -R

## docker honeypot
$dfhttp | polars into-nu |get RequestURI|split column "path="|get column0|uniq -c|sort-by -r count|first 15
$dfhttp | polars into-nu |get RequestURI|split column "path="|get column0|uniq -c|sort-by -r count|where value =~ "create|exec"
