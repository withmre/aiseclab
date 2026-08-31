---
type: atomique
date: 2026-05-10
status: à_implémenter
id: AXE_6_OPS_RESILIENCE_001
source: PROMPT_DEVELOPER_CONTEXT.md
tags: [axe, développement, priorité, livrable]
parent: [[Index_Recherche]]
---

# Axe 6 : Ops & Résilience — Monitoring, Rotation & Agrégation

> **Objectif** : Garantir la stabilité opérationnelle de l'infrastructure AISecLab en cas de charge élevée ou d'accumulation de données, via un monitoring disque proactif, une rotation automatique des captures réseau et une agrégation centralisée des logs.
>
> **Piliers liés** : [[Pilier_SIEM_DefenseStack]] | [[Pilier_Analyseur_Bleu]] | [[Index_Infrastructure]]

---

## 6.1 Monitoring Disque

### Endpoint `/health`

```python
import shutil
from fastapi import FastAPI, HTTPException

app = FastAPI()
DISK_THRESHOLD_PERCENT = 80
WEBHOOK_ALERT_URL = "https://hooks.slack.com/services/xxx"

@app.get("/health")
def health_check():
    total, used, free = shutil.disk_usage("/")
    percent_used = (used / total) * 100
    status = "ok" if percent_used < DISK_THRESHOLD_PERCENT else "warning"
    return {
        "status": status,
        "disk_percent_used": round(percent_used, 2),
        "disk_free_gb": round(free / (1024**3), 2),
        "threshold_percent": DISK_THRESHOLD_PERCENT
    }
```

### Alerte webhook à 80%

```python
import aiohttp

async def alert_disk_usage(percent_used: float):
    if percent_used >= DISK_THRESHOLD_PERCENT:
        async with aiohttp.ClientSession() as session:
            payload = {
                "text": f"Alerte disque : {percent_used:.1f}% utilisé sur le serveur AISecLab"
            }
            await session.post(WEBHOOK_ALERT_URL, json=payload)
```

### Route de test `/api/alert-test`

```python
@app.post("/api/alert-test")
def test_alert():
    """Force l'envoi d'une alerte de test sans condition de seuil."""
    asyncio.create_task(alert_disk_usage(99.9))
    return {"detail": "Alerte de test déclenchée"}
```

---

## 6.2 Rotation PCAPs

### Capture avec rotation automatique via `tshark`

```bash
tshark -i eth0 -w /data/captures/capture.pcap \
  -b filesize:100000 \
  -b files:10 \
  -f "host 172.20.0.3"
```

| Option            | Description                                      |
|-------------------|--------------------------------------------------|
| `-b filesize:100000` | Rotation tous les 100 000 Ko (≈ 98 Mo)         |
| `-b files:10`     | Garde les 10 derniers fichiers (ring buffer)     |
| `-f`              | Filtre BPF : capture uniquement le trafic cible  |

### Script d'archivage `archive_old_pcaps.py`

```python
#!/usr/bin/env python3
import os, shutil, gzip
from datetime import datetime, timedelta

CAPTURE_DIR = "/data/captures"
ARCHIVE_DIR = "/data/archives/pcap"
RETENTION_DAYS = 30

def archive_old_pcaps():
    cutoff = datetime.now() - timedelta(days=RETENTION_DAYS)
    for fname in os.listdir(CAPTURE_DIR):
        if not fname.endswith(".pcap"):
            continue
        fpath = os.path.join(CAPTURE_DIR, fname)
        mtime = datetime.fromtimestamp(os.path.getmtime(fpath))
        if mtime < cutoff:
            os.makedirs(ARCHIVE_DIR, exist_ok=True)
            archive_path = os.path.join(ARCHIVE_DIR, f"{fname}.gz")
            with open(fpath, "rb") as f_in:
                with gzip.open(archive_path, "wb") as f_out:
                    shutil.copyfileobj(f_in, f_out)
            os.remove(fpath)
            print(f"Archivé : {fname}")

if __name__ == "__main__":
    archive_old_pcaps()
```

### Tâche cron

```cron
# /etc/cron.d/aiseclab-pcap-archive
0 3 * * * root /opt/aiseclab/venv/bin/python /opt/aiseclab/scripts/archive_old_pcaps.py >> /var/log/aiseclab/pcap-archive.log 2>&1
```

---

## 6.3 Agrégation Logs Docker et Système

### Logs Docker Compose

```bash
docker compose -f docker-compose.prod.yml logs --tail=10000 --timestamps > /data/logs/docker_$(date +%Y%m%d).log
```

### Parser Nginx / Caddy

```python
import re
from datetime import datetime

NGX_LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) - - \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) .*" (?P<status>\d+) .*'
)

def parse_nginx_line(line: str) -> dict | None:
    m = NGX_LOG_PATTERN.match(line)
    if not m:
        return None
    return {
        "ip": m.group("ip"),
        "timestamp": datetime.strptime(m.group("time"), "%d/%b/%Y:%H:%M:%S %z"),
        "method": m.group("method"),
        "path": m.group("path"),
        "status": int(m.group("status"))
    }
```

### Corrélation cross-service `correlated_events`

Schéma SQLite pour la table d'événements corrélés :

```sql
CREATE TABLE IF NOT EXISTS correlated_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_time REAL NOT NULL,
    source TEXT NOT NULL,       -- 'docker', 'nginx', 'honeypot', 'waf'
    event_type TEXT NOT NULL,   -- 'http_request', 'login_failure', 'trap_triggered'
    ip TEXT,
    session_id TEXT,
    details TEXT,               -- JSON string
    correlation_key TEXT        -- clé de regroupement (ex: IP + fenêtre 60s)
);
CREATE INDEX idx_corr_time ON correlated_events(event_time);
CREATE INDEX idx_corr_ip ON correlated_events(ip);
CREATE INDEX idx_corr_key ON correlated_events(correlation_key);
```

### Requête de corrélation type

```sql
SELECT
    ip,
    COUNT(DISTINCT source) AS source_count,
    GROUP_CONCAT(DISTINCT event_type) AS event_types,
    MIN(event_time) AS first_seen,
    MAX(event_time) AS last_seen
FROM correlated_events
WHERE event_time >= unixepoch('now', '-5 minutes')
GROUP BY ip
HAVING source_count >= 2
ORDER BY source_count DESC;
```

Cette requête identifie les IPs actives sur plusieurs services simultanément, indicateur fort d'un scan ou d'une attaque automatisée.

---

## Checklist opérationnelle

| #   | Vérification                              | Commande / Outil                    |
|-----|-------------------------------------------|-------------------------------------|
| 1   | Espace disque                             | `df -h` / endpoint `/health`        |
| 2   | Rotation PCAP active                      | `ls -lt /data/captures/`            |
| 3   | Archives compressées                      | `ls -lt /data/archives/pcap/`       |
| 4   | Logs Docker accessibles                   | `docker compose logs`               |
| 5   | Corrélations en temps réel                | Requête SQL `correlated_events`     |
| 6   | Alertes webhook testées                   | `curl -X POST /api/alert-test`      |
| 7   | Cron d'archivage en place                 | `cat /etc/cron.d/aiseclab-pcap-archive` |

---

## Liens et références

- [[Index_Recherche]]
- [[Pilier_SIEM_DefenseStack]]
- [[Pilier_Analyseur_Bleu]]
- [[Index_Infrastructure]]
- [[Axe_1_Securite_Critique]]
- [[Matrice_30_Actions_Prioritaires]]
