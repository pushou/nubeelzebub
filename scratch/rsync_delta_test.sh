#!/usr/bin/env bash
# Mesure le volume transfere par rsync quand un fichier grossit legerement.
set -uo pipefail
T="$(mktemp -d /tmp/rsyncdelta.XXXX)"; cd "$T"
: > big
for i in $(seq 1 60000); do printf '{"line":%d,"pad":"%s"}\n' "$i" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" >> big; done
echo "taille du fichier: $(stat -c %s big) octets"
mkdir l1 l2
rsync -a big l1/ >/dev/null; rsync -a big l2/ >/dev/null
printf '{"line":999999,"pad":"xx"}\n' >> big

for d in l1 l2; do
  EXTRA=""
  [ "$d" = l2 ] && EXTRA="--inplace"
  echo "--- option: ${EXTRA:-aucune (rolling checksum)}"
  rsync -a -v --stats $EXTRA big "$d/" 2>&1 | grep -E 'Number of regular files transferred|Total transferred number of bytes|Total file size'
  cmp -s big "$d/big" && echo "  -> fichier local IDENTIQUE" || echo "  -> fichier local DIFFERENT (probleme)"
  echo
done
echo "TESTDIR=$T"
