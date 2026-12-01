#!/usr/bin/env bash
# Determine si rsync applique bien un DELTA (Matched data >> Literal data)
# quand seule une ajout en fin de fichier change, et l'effet de --inplace / -z.
set -uo pipefail
T="$(mktemp -d /tmp/rsyncdelta2.XXXX)"; cd "$T"
mk() { : > big; for i in $(seq 1 200000); do
  printf '{"RemoteAddr":"1.2.3.%d","Protocol":"HTTP","RequestURI":"/x%d/index.php","Msg":"HTTP New request","ts":"2026-11-2%dT0%d:00:00Z"}\n' \
    "$((i%250))" "$((i%500))" "$((i%9))" "$((i%24))" >> big; done; }
mk
SZ=$(stat -c %s big); echo "taille fichier: $SZ octets"
mkdir a b c d
rsync -a big a/ >/dev/null; rsync -a big b/ >/dev/null
rsync -a big c/ >/dev/null; rsync -a big d/ >/dev/null
for i in $(seq 1 2000); do
  printf '{"RemoteAddr":"9.9.9.9","Protocol":"TCP","RequestURI":"/mcp%d","Msg":"New TCP Session","ts":"2026-11-28T16:00:00Z"}\n' "$i" >> big
done
echo "lignes ajoutees: 2000 -> nouvelle taille $(stat -c %s big)"
echo
run() { # $1=label $2=opts $3=dir
  echo "--- $1  [rsync -a $2]"
  rsync -a -v --stats $2 big "$3/" 2>&1 \
    | grep -E 'Number of regular files transferred|Literal data|Matched data|Total transferred number of bytes'
  cmp -s big "$3/big" && echo "  verif contenu: IDENTIQUE" || echo "  verif contenu: CORROMPU"
  echo
}
run "delta par defaut"      ""             a
run "inplace"               "--inplace"    b
run "size-only"             "--size-only"  c
run "compress -z"           "-z"           d
echo "TESTDIR=$T"
