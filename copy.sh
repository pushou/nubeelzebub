#!/usr/bin/env bash
# Synchronise les logs Beelzebub du honeypot T-Pot vers le poste local.
# rsync incrémental remplace scp.
#
# Chemin RÉEL des logs (montage du conteneur beelzebub, vérifié via
# `docker inspect beelzebub` -> Source: /home/tsec/tpotce/data/beelzebub/log):
#     /home/tsec/tpotce/data/beelzebub/log
#
# /data/beelzebub/log est un piège : répertoire orphelin (root, juin 2026),
# plus ancien et sans les rotations récentes. Ne pas l'utiliser.
#
# Rotation observée (2026-11) : le flux courant s'appelle beelzebub.json (non
# compressé, ~500 Mo et croissant en continu). A la rotation il devient
# beelzebub.json.1.gz et les indices plus anciens sont DECALES (shift) :
# .1.gz -> .2.gz, etc. Le serveur n'en conserve que 30, donc le jeu de noms
# local est toujours exactement {beelzebub.json, .1.gz ... .30.gz}. Les .gz sont
# petits (20-750 Ko) : c'est le flux brut de 500 Mo qu'il faut rattraper sans le
# re-telecharger en entier a chaque passe.
#
# Pourquoi rsync plutot que scp :
#   scp re-telechargeait les 500 Mo du flux courant a chaque execution alors que
#   seule une fraction de lignes s'est ajoutee. rsync compare par blocs et ne
#   transfere que ce qui manque.
#
# Mesures faites sur le LIEN SSH REEL (scripts dans scratch/, rsync 3.4.1 local,
# 3.5.0 serveur). Elles contredisent ce qu'on obtient en copie purement locale,
# ou rsync court-circuite son algorithme de delta (Literal data = taille
# complete dans toutes les variantes) : ces tests locaux ne prouvaient rien.
#   * delta, passe 2 apres 3 % de croissance sur 8,4 Mo :
#         Matched data: 8 418 672  /  Literal data: 260 621 octets
#     soit ~3 % du fichier transfere au lieu de 100 %. Gain reel de rsync.
#   * --inplace ne casse PAS ce delta (memes chiffres : Matched 8 418 672,
#     Literal 260 621) et evite un fichier temporaire de 500 Mo a cote de la
#     destination, donc ~1 Go de pic disque dans log/ sinon.
#   * a la ROTATION (le distant repart plus court que le local), --inplace
#     retronque et re-sync correctement : taille et md5 locaux identiques au
#     distant.
#   * --append / --append-verify : A BANNIR. Ils sautent tout fichier local deja
#     >= a la taille distante. A la rotation, le local garde alors l'ancien
#     contenu (34 852 octets au lieu de 741 en test) : fichier faux jusqu'au
#     rattrapage suivant.
#   * --partial : refuse par rsync avec --inplace/--append, donc non cumulable.
#   * --delete : INUTILE ICI. Les deux cotes ont toujours exactement les 30
#     memes noms (verifie : aucun .gz local absent du serveur), et la rotation
#     par shift laisse une fenetre ou un nom manque un instant cote serveur :
#     --delete pourrait y supprimer une archive deja lue. On s'en passe.
#
# Prérequis : rsync des DEUX cotés. Le serveur T-Pot (Debian 13) ne l'a pas
# d'origine ; installe-le une fois :
#     ssh -p "$PORT" -i "$KEY" "$USER@$HOST" "sudo apt-get install -y rsync"
set -euo pipefail

HOST="194.199.227.87"
PORT="64295"
USER="tsec"
KEY="$HOME/.ssh/id_rsa"
REMOTE="/home/tsec/tpotce/data/beelzebub/log"
DEST_DIR="${1:-./log}"

SSH_OPTS=(-p "$PORT" -i "$KEY" -o BatchMode=yes -o ConnectTimeout=15)
ssh_run() { ssh "${SSH_OPTS[@]}" "$USER@$HOST" "$@"; }

mkdir -p "$DEST_DIR"

# rsync doit exister cote serveur, sinon l'erreur remontee est obscure.
if ! ssh_run 'command -v rsync >/dev/null'; then
  echo "ERREUR: rsync est absent du serveur $HOST." >&2
  echo "Installe-le une fois (le serveur a sudo sans mot de passe) :" >&2
  echo "  ssh -p $PORT -i $KEY $USER@$HOST 'sudo apt-get install -y rsync'" >&2
  exit 1
fi

# Echec rapide si le chemin distant est faux ou le conteneur arrete : mieux vaut
# se plaindre ici que de ne rien transferer et laisser croire a une synchro OK.
if ! grep -qx 'beelzebub.json' <<<"$(ssh_run "ls -1 $REMOTE 2>/dev/null" || true)"; then
  echo "ERREUR: pas de fichier 'beelzebub.json' dans $REMOTE." >&2
  echo "Chemin distant probablement faux, ou le conteneur beelzebub ne tourne pas." >&2
  exit 1
fi

# ── 1/2  Rotations gzip ──────────────────────────────────────────────────────
# Fichiers immuables une fois ecrits, MAIS renommeres par shift a chaque
# rotation : un .5.gz local n'a donc plus le meme contenu que le .5.gz distant
# des qu'une rotation a eu lieu. Le re-transfert est inevitable et negligeable
# (30 fichiers, ~1 Mo au total). Pas de -z : deja gzippe, ca ne fait que bruler
# du CPU.
# -rlptD au lieu de -a : Beelzebub tourne root sur le serveur et ses permissions
# (770, groupe inexistant ici) n'ont pas de sens en local. --chmod ne s'applique
# que si -p est actif (verifie en --dry-run --itemize : sans -p, pas de 'p').
RS_FLASK=(-e "ssh ${SSH_OPTS[*]}" -rlptD --chmod=D750,F640 --info=stats2,name0,flist0)
echo "== 1/2  Rotations gzip (beelzebub.json.*.gz)"
rsync "${RS_FLASK[@]}" \
  --include='beelzebub.json.*.gz' --exclude='*' \
  "$USER@$HOST:$REMOTE/" "$DEST_DIR/"

# ── 2/2  Flux courant : gros, mutable, append-only ───────────────────────────
echo
echo "== 2/2  Flux courant beelzebub.json"
# -z : le JSON brut se comprime tres bien, gain direct sur le lien.
# --inplace : voir les mesures en tete (delta preserve, pas de tmp de 500 Mo).
# Code 24 = "some files vanished" : attendu, le fichier grossit (voire rotate)
# pendant la lecture. Pas une erreur : la passe suivante rattrape la suite.
set +e
rsync "${RS_FLASK[@]}" -z --inplace \
  --include='beelzebub.json' --exclude='*' \
  "$USER@$HOST:$REMOTE/" "$DEST_DIR/"
rc=$?
set -e
if [ "$rc" -gt 24 ]; then
  echo "ERREUR: rsync s'est arrete avec le code $rc." >&2
  exit "$rc"
fi
if [ "$rc" -eq 24 ]; then
  echo "(code 24 : le flux a tourne pendant le transfert, normal, re-execute pour la suite)"
fi

echo
echo "OK: logs synchronises dans $DEST_DIR"
ls -lh "$DEST_DIR"/beelzebub.json 2>/dev/null || true
printf 'rotations .gz en local: %s\n' "$(find "$DEST_DIR" -maxdepth 1 -name 'beelzebub.json.*.gz' | wc -l)"
