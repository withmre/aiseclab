---
type: atomique
date: 2026-05-10
status: à_implémenter
id: AXE_1_SECURITE_CRITI_001
source: PROMPT_DEVELOPER_CONTEXT.md
tags: [axe, développement, priorité, livrable]
parent: [[Index_Recherche]]
---

# Axe 1 : Sécurité Critique — Hardening Infrastructure & Déploiement

> **Objectif** : Durcir l'ensemble de la chaîne de déploiement du projet AISecLab, du webhook de mise à jour jusqu'au déploiement blue-green sans coupure, en passant par un rate limiting résilient sur `/login`.
>
> **Pilier lié** : [[Pilier_SIEM_DefenseStack]] | [[Pilier_Analyseur_Bleu]] | [[Index_Infrastructure]]

---

## 1.1 Hardening Webhook Systemd

Le webhook de déploiement constitue la surface d'attaque la plus critique : il écoute sur le réseau, exécute des commandes shell et redémarre des services. Six actions de durcissement sont requises.

### Action 1.1.1 — Utilisateur dédié `webhook`

Créer un utilisateur système sans shell interactif et sans privilèges sudo globaux :

```bash
sudo useradd -r -s /usr/sbin/nologin -M webhook
sudo mkdir -p /opt/webhook
sudo chown -R webhook:webhook /opt/webhook
```

Le service systemd doit s'exécuter sous cet identifiant via la directive `User=webhook`.

### Action 1.1.2 — Secret externalisé

Ne jamais coder en dur le secret de signature HMAC dans le script Python du webhook. Utiliser un fichier de permissions restreintes :

```bash
sudo install -m 600 /dev/null /etc/webhook/webhook.env
sudo sh -c 'echo "WEBHOOK_SECRET=$(openssl rand -hex 32)" > /etc/webhook/webhook.env'
sudo chown webhook:webhook /etc/webhook/webhook.env
```

### Action 1.1.3 — `EnvironmentFile` systemd

Intégrer le secret via la directive `EnvironmentFile` dans l'unité systemd :

```ini
[Service]
Type=simple
User=webhook
Group=webhook
WorkingDirectory=/opt/webhook
EnvironmentFile=/etc/webhook/webhook.env
ExecStart=/opt/webhook/venv/bin/python /opt/webhook/webhook_server.py
Restart=on-failure
RestartSec=5
```

Cette séparation empêche la fuite du secret via `ps e` ou `/proc/<pid>/environ` si les permissions sont correctes.

### Action 1.1.4 — Reverse proxy Caddy

Caddy fait office de reverse proxy TLS automatique et de rate limiter de couche 7 :

```caddyfile
webhook.aisec.local {
    reverse_proxy localhost:9000
    tls internal
    header -Server
}
```

Le webhook natif n'écoute que sur `127.0.0.1:9000` ; aucune exposition directe sur l'interface publique.

### Action 1.1.5 — Allowlist IP dynamique

Implémenter une allowlist IP côté webhook, consultable à chaque requête (reload sans redémarrage via `SIGHUP` ou relecture fichier) :

```python
ALLOWLIST_PATH = "/etc/webhook/allowlist.txt"

def is_ip_allowed(src_ip: str) -> bool:
    try:
        with open(ALLOWLIST_PATH) as f:
            allowed = {line.strip() for line in f if line.strip()}
        return src_ip in allowed
    except FileNotFoundError:
        return False
```

### Action 1.1.6 — HTTPS only

Forcer la vérification TLS côté client webhook (si le serveur upstream utilise un certificat valide) et rejeter toute requête `http://` non redirigée.

---

## 1.2 Rate Limiting Renforcé `/login`

Le endpoint `/login` de [[Pilier_SIEM_DefenseStack]] doit résister aux attaques par dictionnaire et par force brute sans dégrader les performances globales.

### Action 1.2.1 — Mémoire première ligne de défense

Utiliser une structure en mémoire (`asyncio.Lock` + `dict`) pour tracker les tentatives par IP sur une fenêtre glissante de 60 secondes. Seuil : 5 tentatives avant écriture SQLite.

### Action 1.2.2 — SQLite persistant `login_attempts`

Schéma minimal de la table :

```sql
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    username TEXT,
    attempted_at REAL NOT NULL,  -- timestamp UTC
    success INTEGER DEFAULT 0
);
CREATE INDEX idx_login_ip_time ON login_attempts(ip, attempted_at);
```

### Action 1.2.3 — Middleware blocage avant bcrypt

Le middleware de rate limiting doit intercepter la requête **avant** tout calcul `bcrypt` coûteux. Architecture en pipeline :

1. IP extraction (`X-Forwarded-For` fallback `REMOTE_ADDR`)
2. Lookup mémoire → si bloqué, HTTP 429 immédiat
3. Lookup SQLite → si seuil dépassé, HTTP 429
4. Sinon, délai exponentiel puis passage au handler d'authentification

### Action 1.2.4 — Délai exponentiel `asyncio.sleep` max 2s

```python
import asyncio

def compute_backoff(attempt_count: int, max_delay: float = 2.0) -> float:
    delay = min(0.1 * (2 ** attempt_count), max_delay)
    return delay

# Dans le middleware
await asyncio.sleep(compute_backoff(count))
```

Cette latence artificielle pénalise les attaquants automatisés sans impacter les utilisateurs légitimes (1–2 tentatives).

---

## 1.3 Déploiement Blue-Green Sans Coupure

### Action 1.3.1 — Build sans `down`

```bash
docker compose -f docker-compose.prod.yml build --parallel
```

Jamais de `docker compose down` en première étape. Le build se fait sur les images statiques, le trafic continue de servir l'ancien conteneur.

### Action 1.3.2 — Healthcheck intégré

```yaml
healthcheck:
  test: ["CMD", "curl", "-f", "http://localhost:8000/health"]
  interval: 10s
  timeout: 5s
  retries: 3
  start_period: 15s
```

### Action 1.3.3 — Recréation conditionnelle

```bash
docker compose -f docker-compose.prod.yml up -d --no-deps --build <service>
```

Utiliser `--no-deps` pour ne pas redémarrer les services dépendants si leur image n'a pas changé.

### Action 1.3.4 — Reload systemd conditionnel

```bash
if systemctl is-active --quiet defensestack; then
    sudo systemctl reload defensestack || sudo systemctl restart defensestack
fi
```

Le `reload` préféré au `restart` préserve les connexions actives.

---

## Commandes UFW de référence

```bash
ufw default deny incoming
ufw allow 22/tcp
ufw allow 80/tcp                                  # Caddy : honeypot public + /webhook*
ufw allow 443/tcp
ufw allow in on wg0 to any port <port-admin> proto tcp   # dashboard SIEM, WireGuard SEULEMENT
ufw enable
```

**Ne jamais rouvrir le port d'administration ni `9000/tcp` sur l'IP publique.**
Il porte
`/api/settings` (réécriture de `.env`), `/api/block-ip` et `/api/attacker/config`,
en HTTP clair : il a été fermé le 2026-08-13 et n'est joignable que dans le
tunnel WireGuard ou en loopback. Le 9000 binde `127.0.0.1` et passe par Caddy.

| Port    | Service                          | Direction |
|---------|----------------------------------|-----------|
| 22/tcp  | SSH administration               | IN        |
| 80/tcp, 443/tcp | Caddy (honeypot + webhook) | IN     |
| port admin | Dashboard SIEM DefenseStack    | IN, **sur `wg0` uniquement** |
| 9000/tcp | Webhook de déploiement GitHub   | loopback seulement, jamais ouvert |

---

## Liens et références

- [[Index_Recherche]]
- [[Matrice_30_Actions_Prioritaires]]
- [[Pilier_SIEM_DefenseStack]]
- [[Pilier_Analyseur_Bleu]]
- [[Index_Infrastructure]]
- [[Axe_6_Ops_Resilience]]
