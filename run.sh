#!/usr/bin/env bash
# Lance le pipeline Rust/polars Beelzebub (chargement passe unique + agrégations).
# Utilisation (depuis la racine nubeelzebub) :
#   ./run.sh            # logs par défaut ./log, sortie dans ./json
#   LOGDIR=/path ./run.sh
#   BUILD=0 ./run.sh    # ne pas reconstruire (binaire déjà à jour)
#   LATEST=1 ./run.sh   # analyser UNIQUEMENT le fichier de log le plus récent
#   ./run.sh --latest   # idem, en argument de ligne de commande

set -euo pipefail

# Racine du projet (= répertoire de ce script).
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

LOGDIR="${LOGDIR:-$ROOT/log}"
BUILD="${BUILD:-1}"
LATEST="${LATEST:-0}"
BIN="${BIN:-$ROOT/rust-version/target/release/beelzebub_rust}"

# Arguments de ligne de commande : --latest force LATEST=1.
for a in "$@"; do
    if [[ "$a" == "--latest" ]]; then
        LATEST=1
    else
        LOGDIR="$a"
    fi
done

# Options passées au binaire.
ARGS=""
if [[ "$LATEST" == "1" ]]; then
    ARGS="--latest"
    echo "▶ mode --latest : lecture du fichier de log le plus récent uniquement"
fi

# Construit la release si demandé ou si le binaire manque.
if [[ "$BUILD" != "0" ]]; then
    echo "▶ build release…"
    (cd "$ROOT/rust-version" && cargo build --release)
elif [[ ! -x "$BIN" ]]; then
    echo "▶ binaire absent, build release…"
    (cd "$ROOT/rust-version" && cargo build --release)
fi

echo "▶ logs : $LOGDIR"
echo "▶ exécution du pipeline…"

/usr/bin/time -v "$BIN" "$LOGDIR" $ARGS

# Affichage des résumés : le Rust a écrit les CSV (json/summary_*.csv),
# nushell les lit et les affiche en tables native (petits résumés, pas la
# dataframe), fidèle au script d'origine mais sans le gros flux en nushell.
if command -v nu >/dev/null 2>&1; then
    echo "▶ affichage des résumés (nu view.nu)…"
    nu view.nu "$ROOT/json"
    echo "▶ affichage du rapport complet (nu rapport.nu)…"
    nu rapport.nu "$ROOT/json"
else
    echo "⚠ nushell absent : résumés CSV dispo dans $ROOT/json"
fi

echo "✔ terminé (parquets + résumés CSV dans $ROOT/json)"
