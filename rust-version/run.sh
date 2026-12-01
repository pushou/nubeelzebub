#!/usr/bin/env bash
# Lance le pipeline Rust/polars Beelzebub (chargement passe unique + agrégations).
# Utilisation :
#   ./run.sh            # logs par défaut ../log, sortie dans ./json
#   LOGDIR=../log ./run.sh
#   BUILD=0 ./run.sh    # ne pas reconstruire (binaire déjà à jour)

set -euo pipefail

# Répertoire du projet (là où vit ce script).
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

LOGDIR="${LOGDIR:-../log}"
BUILD="${BUILD:-1}"
BIN="${BIN:-$DIR/target/release/beelzebub_rust}"

# Construit la release si demandé ou si le binaire manque.
if [[ "$BUILD" != "0" ]]; then
    echo "▶ build release…"
    cargo build --release
elif [[ ! -x "$BIN" ]]; then
    echo "▶ binaire absent, build release…"
    cargo build --release
fi

echo "▶ logs : $LOGDIR"
echo "▶ exécution du pipeline…"

/usr/bin/time -v "$BIN" "$LOGDIR"

echo "✔ terminé (parquets dans $DIR/json)"
