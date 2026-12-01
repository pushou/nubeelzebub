#!/usr/bin/env bash
# Test de semantique rsync : --delete avec filtres combine (include gz + json,
# exclude tout le reste) et deux passes successives.
set -uo pipefail
T="$(mktemp -d /tmp/rsyntest.XXXX)"
mkdir -p "$T/src" "$T/dst"
cd "$T"
echo rot1 > src/beelzebub.json.1.gz
echo rot2 > src/beelzebub.json.2.gz
echo rot3 > src/beelzebub.json.3.gz
echo stream > src/beelzebub.json
# destination : contient des rotations DEJA SUPPRIMEES cote serveur (1->5 vs 1->3)
echo rot1 > dst/beelzebub.json.1.gz
echo rot2 > dst/beelzebub.json.2.gz
echo rot3 > dst/beelzebub.json.3.gz
echo rot4 > dst/beelzebub.json.4.gz
echo rot5 > dst/beelzebub.json.5.gz
echo stream > dst/beelzebub.json
# artefacts locaux qui ne doivent SURTOUT PAS etre supprimes
mkdir -p dst/parquet
echo x > dst/parquet/a.parquet
echo y > dst/attacks.csv
echo z > dst/commands.json.1.gz

FILT="--include=beelzebub.json.*.gz --include=beelzebub.json --exclude=*"
echo "--- AVANT dst:"; ls dst
echo "--- pass 1 (--delete, filtres combines)"
rsync -a --delete $FILT src/ dst/; echo "exit=$?"
echo "--- pass 2 (re-execution, doit etre no-op)"
rsync -a --delete $FILT src/ dst/; echo "exit=$?"
echo "--- APRES dst:"; ls dst
echo "--- dst/parquet:"; ls dst/parquet
echo "TESTDIR=$T"
