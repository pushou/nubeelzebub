#!/usr/bin/env bash
# Mesure le delta rsync REEL sur le lien SSH. En copie purement locale rsync
# court-circuite l'algorithme de delta (Literal data = taille complete dans
# toutes les variantes testees), ce qui rendait le test local inutile : il
# fallait mesurer sur le transport reseau pour savoir ce que rsync apporte
# vraiment par rapport a scp.
#
# Question : quand le fichier distant grossit de ~1 %, combien d'octets sont
# effectivement transfere ? C'est toute la valeur du passage scp -> rsync.
set -uo pipefail

HOST="194.199.227.87"; PORT="64295"; USER="tsec"; KEY="$HOME/.ssh/id_rsa"
SSH=(-p "$PORT" -i "$KEY" -o BatchMode=yes -o ConnectTimeout=15)
RDIR="rtest"
D1="/home/pouchou/Nextcloud/dev/dev_nushell/nubeelzebub/scratch/rsrem_dst1"
D2="/home/pouchou/Nextcloud/dev/dev_nushell/nubeelzebub/scratch/rsrem_dst2"
mkdir -p "$D1" "$D2"

echo "== 1. preparation d'un fichier distant de ~20 Mo (lignes JSON homogenes)"
ssh "${SSH[@]}" "$USER@$HOST" "mkdir -p ~/$RDIR && : > ~/$RDIR/big
for i in \$(seq 1 60000); do
  printf '{\"RemoteAddr\":\"1.2.3.%d\",\"Protocol\":\"HTTP\",\"RequestURI\":\"/p%d/index.php\",\"Msg\":\"HTTP New request\",\"ID\":\"aaa00000-0000-0000-0000-%08d\"}\n' \$((i%250)) \$((i%500)) \$i >> ~/$RDIR/big
done
stat -c 'taille distante: %s octets' ~/$RDIR/big"

echo "== 2. passe initiale (transfert complet inevitable)"
rsync -a -v --stats -e "ssh ${SSH[*]}" "$USER@$HOST:$RDIR/big" "$D1/" 2>&1 \
  | grep -E 'Number of regular files|Literal data|Matched data|Total transferred number'

echo "== 3. le serveur ajoute 2000 lignes (~1 % de plus)"
ssh "${SSH[@]}" "$USER@$HOST" "for i in \$(seq 1 2000); do
  printf '{\"RemoteAddr\":\"9.9.9.9\",\"Protocol\":\"TCP\",\"RequestURI\":\"/mcp%d\",\"Msg\":\"New TCP Session\",\"ID\":\"bbb00000-0000-0000-0000-%08d\"}\n' \$i \$i >> ~/$RDIR/big
done
stat -c 'taille distante: %s octets' ~/$RDIR/big"

echo "== 4. passe 2 : delta attendu (Matched data >> Literal data)"
rsync -a -v --stats -e "ssh ${SSH[*]}" "$USER@$HOST:$RDIR/big" "$D1/" 2>&1 \
  | grep -E 'Number of regular files|Literal data|Matched data|Total transferred number'
cmp -s "$D1/big" <(ssh "${SSH[@]}" "$USER@$HOST" "cat ~/$RDIR/big") && echo "  contenu local: IDENTIQUE au distant" || echo "  contenu local: DIFFERENT (probleme)"

echo "== 5. passe 3 : avec -z (compression sur le lien)"
rsync -a -v --stats -z -e "ssh ${SSH[*]}" "$USER@$HOST:$RDIR/big" "$D2/" 2>&1 \
  | grep -E 'Number of regular files|Literal data|Matched data|Total transferred number'

echo "== 6. nettoyage du fichier de test cote serveur"
ssh "${SSH[@]}" "$USER@$HOST" "rm -rf /home/tsec/$RDIR && echo 'supprime: /home/tsec/rtest'"
