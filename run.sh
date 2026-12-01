#!/usr/bin/env bash
# Lance le pipeline Rust/polars Beelzebub (chargement passe unique + agrégations).
# Utilisation (depuis la racine nubeelzebub) :
#   ./run.sh            # logs par défaut ./log, sortie dans ./json
#   LOGDIR=/path ./run.sh
#   BUILD=0 ./run.sh    # ne pas reconstruire (binaire déjà à jour)

set -euo pipefail

# Racine du projet (= répertoire de ce script).
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

LOGDIR="${LOGDIR:-$ROOT/log}"
BUILD="${BUILD:-1}"
BIN="${BIN:-$ROOT/rust-version/target/release/beelzebub_rust}"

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

/usr/bin/time -v "$BIN" "$LOGDIR"

echo "✔ terminé (parquets dans $ROOT/json)"
