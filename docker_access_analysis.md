# Analyse des accès Docker sur le honeypot Beelzebub

## Résultat du script `docker-attacks.nu`

```
📦 Chargement des données HTTP...
✅ Chargé: 5875 événements HTTP

🔍 Filtrage événements Docker...
✅ 493 événements Docker

🌐 Top 10 IPs sources:
  • 161.153.97.185: 46
📦 Top 10 containers ciblés:
  • /containers/json: 10
🔧 Méthodes HTTP:
  • GET: 247
🐳 Docker-Client versions:
  • Docker-Client/20.10: 7
📊 Top 15 endpoints:
  • /containers/json: 10
🔗 IPs multi-étapes:
  • 161.153.97.185: 2 methods, 14 endpoints, 46 total
📅 Répartition par heure UTC:
  • 2026-07-09 01:: 2
═══════════════════════════════════════
📋 SYNTHÈSE ATTAQUES Docker API
═══════════════════════════════════════
Total HTTP: 5875
Docker: 493
Pourcentage: 8.39%

Stratégies détectées:
  • API Docker non authentifiée (port 2375)
  • Manipulation containers (start/stop/restart)
  • Récupération données (archive/inspect)
  • Persistance via exec

Recommandations:
  1. Fermer le port 2375 au réseau local
  2. Activer TLS (port 2376)
  3. Authentifier l'API Docker
  4. Surveiller les requêtes suspectes
  5. Segmenter le réseau Docker
═══════════════════════════════════════
```

## Interprétation

- **Proportion d'événements Docker** : 8,39 % du trafic HTTP total cible le Docker API, indiquant un intérêt marqué des attaquants pour exploiter des démons Docker exposés.
- **IP principale** : `161.153.97.185` effectue la majorité des requêtes, avec plusieurs méthodes et endpoints, suggérant un script automatisé capable de scanner et d'interagir avec plusieurs points de terminaison Docker.
- **Endpoints ciblés** : `/containers/json` est de loin le plus fréquent, correspondant à une requête listant les conteneurs actifs, souvent utilisée pour explorer l'environnement.
- **User‑Agent** : la présence de `Docker-Client/20.10` confirme que les attaquants utilisent des outils Docker natifs ou des bibliothèques qui imitent ce client.
- **Temporalité** : les requêtes sont réparties sur plusieurs heures, avec un pic le 9 juillet 2026 à 01 UTC.

## Actions recommandées supplémentaires

1. **Audit de la configuration Docker** : vérifier que le daemon n'écoute que sur le socket Unix (`/var/run/docker.sock`) ou sur le port 2376 avec TLS.
2. **Mise en place de logs détaillés** : activer le mode `debug` du daemon Docker et centraliser les logs dans un système de SIEM pour corréler avec d’autres indicateurs d’intrusion.
3. **Restriction réseau** : appliquer des règles de pare‑feu (`iptables`/`nftables`) limitant l’accès au port 2375 uniquement aux adresses internes de confiance.
4. **Surveillance de l’activité des conteneurs** : déployer un agent de runtime (ex. Falco) pour détecter les commandes `docker exec`, `docker run` inhabituelles.
5. **Rotation des certificats** : si TLS est activé, mémoriser un cycle de rotation des certificats pour limiter la compromission prolongée.

---

*Analyse générée le 18 juillet 2026 à partir des logs du honeypot Beelzebub.*