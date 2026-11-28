---
name: auto-skill-fix-beelzebub-log-mount
description: Fix Beelzebub log path, rename to .json, and align docker-compose + logrotate on TPOT machines
source: auto-skill
extracted_at: '2026-06-22T06:55:00.000Z'
---

## Context

Beelzebub TPOT deployments on remote machines (e.g. 194.199.227.87) have **fragmented log paths** in their docker-compose. The `beelzebub.log` file is written to a `./data/` directory (relative to docker-compose) while logrotate expects `/data/beelzebub/log/` and logs must be `.json` for logrotate to process them.

Key detail: `/data` is a **symlink** → `/home/tsec/tpotce` (NOT `/home/tsec/tpotce/data`).
So `/data/beelzebub/log/` = `/home/tsec/tpotce/beelzebub/log/`, **not** `/home/tsec/tpotce/data/beelzebub/log/`.

### Default structure (broken)

```yaml
volumes:
  - ${TPOT_DATA_PATH}/beelzebub/log:/configurations/log          # ← vide, inutilisé
  - ./data/beelzebub/log/beelzebub.log:/logs                     # ← relative, inattendu
```

Le fichier finit dans `/home/tsec/tpotce/docker/beelzebub/data/beelzebub/log/beelzebub.log` au lieu de `/data/beelzebub/log/`.

## Fix

### 1. Renommer le fichier en .json

Le logrotate utilise le pattern `/data/beelzebub/log/*.json` mais le fichier s'appelle `.log`.

```bash
# Arrêter le container
cd /home/tsec/tpotce/docker/beelzebub
docker stop beelzebub && docker rm beelzebub

# Renommer (le fichier peut être un dossier si Docker a créé un mount répertoire)
sudo rm -rf /data/beelzebub/log/beelzebub.log /data/beelzebub/log/beelzebub.log.*.gz

# Créer le fichier .json propre
sudo mkdir -p /data/beelzebub/log
sudo touch /data/beelzebub/log/beelzebub.json
sudo chown tpot:tpot /data/beelzebub/log/beelzebub.json
sudo chmod 666 /data/beelzebub/log/beelzebub.json
```

### 2. Modifier docker-compose

Dans `/home/tsec/tpotce/docker/beelzebub/docker-compose.yml` :

⚠️ **Ne pas utiliser `${TPOT_DATA_PATH}`** — il est relatif (`./data`) et résout à un chemin différent de `/data`. Utiliser le chemin absolu `/data/beelzebub/log/beelzebub.json`.

```yaml
volumes:
  - ${TPOT_DATA_PATH}/beelzebub/key:/configurations/key:ro
  - ${TPOT_DATA_PATH}/beelzebub/log:/configurations/log:ro       # ← devenu read-only
  - /data/beelzebub/log/beelzebub.json:/logs                     # ← chemin absolu, .json
```

Rendu :
```diff
-      - ${TPOT_DATA_PATH}/beelzebub/log:/configurations/log
+      - ${TPOT_DATA_PATH}/beelzebub/log:/configurations/log:ro
-      - ${TPOT_DATA_PATH}/beelzebub/log/beelzebub.log:/logs
+      - /data/beelzebub/log/beelzebub.json:/logs
```

### 3. Mettre à jour logrotate

Deux fichiers à modifier : le déployé et le template tpotinit.

```bash
# Déployé sur la machine
sudo sed -i 's|/data/beelzebub/log/beelzebub.log|/data/beelzebub/log/beelzebub.json|' /etc/logrotate.d/tpot

# Template tpotinit (pour les déploiements futurs)
sed -i 's|/data/beelzebub/log/beelzebub.log|/data/beelzebub/log/beelzebub.json|' /home/tsec/tpotce/docker/tpotinit/dist/etc/logrotate/logrotate.conf
```

### 4. Reconstruire le container

⚠️ **Utiliser `docker rm -f` puis `docker compose up -d`** si Docker a un stale cache sur l'ancien mount.

```bash
cd /home/tsec/tpotce/docker/beelzebub
docker rm -f beelzebub 2>/dev/null
docker compose up -d beelzebub
```

### 5. Vérifier

```bash
docker inspect beelzebub --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}'
# Attendu: /data/beelzebub/log/beelzebub.json -> /logs

ls -lh /data/beelzebub/log/beelzebub.json
# Attendu: -rw-rw-rw- tpot tpot (pas un dossier)

docker inspect beelzebub --format 'Status={{.State.Status}}'
# Attendu: Status=running

cat /data/beelzebub/log/beelzebub.json | head -3
# Attendu: lignes JSON de logs Beelzebub
```

## Common pitfalls

1. **Docker mount comme dossier** : Si le fichier n'existe pas avant le mount, Docker crée un répertoire → `open ./logs: is a directory`. Toujours `touch` le fichier **avant** de remonter.
2. **Stale mount** : Si Docker se souvient d'un ancien mount (fichier vs dossier), utiliser `docker rm -f` au lieu de `docker compose up -d`.
3. **TPOT_DATA_PATH relatif** : `./data` dans le `.env` de beelzebub résout selon le répertoire du docker-compose, PAS selon `/`. Utiliser toujours `/data/...` en chemin absolu.
4. **Permission denied** : L'user SSH (`tsec`) n'est pas `tpot`. Utiliser `sudo` pour manipuler les fichiers log.
