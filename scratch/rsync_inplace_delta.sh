#!/usr/bin/env bash
# Verifier que --inplace conserve l'algorithme de delta sur le lien SSH.
# C'est le point qui decide des options finales de copy.sh : --inplace sert a
# eviter un fichier temporaire de 500 Mo a cote de la destination, mais s'il
# force un transfert complet a chaque passe il ne sert plus a rien.
set -uo pipefail

HOST="194.199.227.87"; PORT="64295"; USER="tsec"; KEY="$HOME/.ssh/id_rsa"
SSH=(-p "$PORT" -i "$KEY" -o BatchMode=yes -o ConnectTimeout=15)
RDIR="rtest2"
D1="/home/pouchou/Nextcloud/dev/dev_nushell/nubeelzebub/scratch/rsrem_dst1"
D3="/home/pouchou/Nextcloud/dev/dev_nushell/nubeelzebub/scratch/rsrem_dst3"
mkdir -p "$D1" "$D3"

ssh "${SSH[@]}" "$USER@$HOST" "mkdir -p ~/$RDIR && : > ~/$RDIR/big
for i in \$(seq 1 60000); do
  printf '{\"RemoteAddr\":\"1.2.3.%d\",\"Protocol\":\"HTTP\",\"RequestURI\":\"/p%d/index.php\",\"Msg\":\"HTTP New request\",\"ID\":\"aaa00000-0000-0000-0000-%08d\"}\n' \$((i%250)) \$((i%500)) \$i >> ~/$RDIR/big
done
stat -c 'taille distante: %s octets' ~/$RDIR/big"

echo "== passe initiale vers dst3"
rsync -a -v --stats --inplace -z -e "ssh ${SSH[*]}" "$USER@$HOST:$RDIR/big" "$D3/" 2>&1 \
  | grep -E 'Number of regular files|Literal data|Matched data'

ssh "${SSH[@]}" "$USER@$HOST" "for i in \$(seq 1 2000); do
  printf '{\"RemoteAddr\":\"9.9.9.9\",\"Protocol\":\"TCP\",\"RequestURI\":\"/mcp%d\",\"Msg\":\"New TCP Session\",\"ID\":\"bbb00000-0000-0000-0000-%08d\"}\n' \$i \$i >> ~/$RDIR/big
done
stat -c 'taille distante apres ajout: %s octets' ~/$RDIR/big"

echo "== passe 2 AVEC --inplace : le delta survit-il ?"
rsync -a -v --stats --inplace -z -e "ssh ${SSH[*]}" "$USER@$HOST:$RDIR/big" "$D3/" 2>&1 \
  | grep -E 'Number of regular files|Literal data|Matched data'
echo "   (attendu: Matched data >> Literal data => delta conserve)"

echo "== verification du contenu"
ssh "${SSH[@]}" "$USER@$HOST" "md5sum ~/$RDIR/big" | cut -d' ' -f1
md5sum "$D3/big" | cut -d' ' -f1

echo "== rotation simulee : distant reinitialise a 200 lignes"
ssh "${SSH[@]}" "$USER@$HOST" ": > ~/$RDIR/big
for i in \$(seq 1 200); do
  printf '{\"RemoteAddr\":\"5.5.5.5\",\"Protocol\":\"SSH\",\"Msg\":\"New SSH Session\",\"ID\":\"ccc00000-0000-0000-0000-%08d\"}\n' \$i >> ~/$RDIR/big
done
stat -c 'taille distante: %s octets' ~/$RDIR/big"
rsync -a -v --stats --inplace -z -e "ssh ${SSH[*]}" "$USER@$HOST:$RDIR/big" "$D3/" 2>&1 \
  | grep -E 'Number of regular files|Literal data|Matched data'
echo "taille locale apres rotation: $(stat -c %s "$D3/big") (doit egaler la taille distante)"
echo "== distant: $(ssh "${SSH[@]}" "$USER@$HOST" "md5sum ~/$RDIR/big" | cut -d' ' -f1)"
echo "== local : $(md5sum "$D3/big" | cut -d' ' -f1)"

echo "== nettoyage"
ssh "${SSH[@]}" "$USER@$HOST" "rm -rf /home/tsec/$RDIR && echo 'supprime: /home/tsec/$RDIR'"
