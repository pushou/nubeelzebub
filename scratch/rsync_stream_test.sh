#!/usr/bin/env bash
# Test des options rsync pour le flux courant beelzebub.json :
#  A) fichier distant GROSSE  -> doit transferer seulement le delta
#  B) fichier distant PLUS COURT que le local (rotation: beelzebub.json
#     rename en .1.gz puis nouveau fichier vide) -> doit quand meme se sync
# On compare --append (skip si local >= distant), --inplace, et defaut.
set -uo pipefail
T="$(mktemp -d /tmp/rsyncstream.XXXX)"
cd "$T"
mkdir src dst

mkpayload() { # $1 = taille en nombre de lignes
  local n=$1 f=$2
  : > "$f"
  for i in $(seq 1 "$n"); do printf '{"line":%d,"pad":"%s"}\n' "$i" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" >> "$f"; done
}

echo "############ A) croissance : distant 400 lignes -> local 400, puis distant 460"
mkpayload 400 src/beelzebub.json
for OPT in "--inplace" "--append" "--append-verify" "defaut"; do
  rm -rf "d_$OPT"; mkdir "d_$OPT"
  rsync -a $OPT src/beelzebub.json "d_$OPT/" >/dev/null 2>&1
  mkpayload 460 src/beelzebub.json          # le serveur a grossi
  out=$(rsync -a -v --stats $OPT src/beelzebub.json "d_$OPT/" 2>&1)
  transferred=$(printf '%s' "$out" | sed -n 's/^Number of regular files transferred: //p')
  bytes=$(printf '%s' "$out" | sed -n 's/^Total transferred number of bytes sent: //p')
  same=$(cmp -s src/beelzebub.json "d_$OPT/beelzebub.json" && echo IDENTIQUE || echo DIFFERENT)
  printf '  %-16s transfere=%s octets=%s -> %s\n' "$OPT" "${transferred:-aucun}" "${bytes:-?}" "$same"
done

echo
echo "############ B) ROTATION : distant reinitialise (10 lignes) alors que local a 460"
mkpayload 10 src/beelzebub.json
for OPT in "--inplace" "--append" "--append-verify" "defaut"; do
  out=$(rsync -a -v --stats $OPT src/beelzebub.json "d_$OPT/" 2>&1)
  warn=$(printf '%s' "$out" | grep -io 'diminished file[^,]*' | head -1)
  bytes=$(printf '%s' "$out" | sed -n 's/^Total transferred number of bytes sent: //p')
  ls_local=$(stat -c %s "d_$OPT/beelzebub.json" 2>/dev/null)
  ls_src=$(stat -c %s src/beelzebub.json)
  same=$(cmp -s src/beelzebub.json "d_$OPT/beelzebub.json" && echo IDENTIQUE || echo DIFFERENT)
  printf '  %-16s octets=%s taille_locale=%s (src=%s) -> %s  %s\n' "$OPT" "${bytes:-0}" "$ls_local" "$ls_src" "$same" "${warn:+[$warn]}"
done
echo "TESTDIR=$T"
