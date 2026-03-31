# 🛡️ IDS-Arovo — Système de Détection d'Intrusion

> Système de détection d'intrusion en temps réel avec tableau de bord web, agent de monitoring sur une VM Vagrant, et scripts d'attaque lancés depuis le PC local.

---

## 📋 Architecture

```
┌───────────────────────────────────┐       ┌──────────────────────────────────┐
│  PC LOCAL (Machine Hôte)          │       │  VM VAGRANT (Machine Cible)      │
│                                   │       │  IP : 192.168.56.10              │
│  ┌─────────────────────────────┐  │       │                                  │
│  │  📊 Dashboard Web (:3000)   │  │       │  ┌────────────────────────────┐  │
│  │  Express + Socket.IO        │◀─┼───────┼──│  🛡️ Agent IDS (Python)     │  │
│  │  http://localhost:3000      │  │alertes│  │  • Surveillance auth.log   │  │
│  └─────────────────────────────┘  │(HTTP) │  │  • Surveillance nginx      │  │
│                                   │       │  │  • Surveillance Snort       │  │
│  ┌─────────────────────────────┐  │       │  │  • Intégrité des fichiers  │  │
│  │  🗡️ Scripts d'Attaque       │  │       │  │  • Surveillance réseau     │  │
│  │  • Scan de ports (nmap)     │──┼───────┼─▶│  • Surveillance système    │  │
│  │  • Force brute SSH          │  │attaque│  └────────────────────────────┘  │
│  │  • Simulation DoS           │  │       │                                  │
│  │  • Injection SQL            │  │       │  ┌────────────────────────────┐  │
│  │  • Attaque XSS              │  │       │  │  🎯 Services Exposés       │  │
│  │  • Traversée répertoire     │  │       │  │  • Nginx (port 80)         │  │
│  └─────────────────────────────┘  │       │  │  • SSH (port 22)           │  │
│                                   │       │  │  • App vulnérable          │  │
└───────────────────────────────────┘       │  └────────────────────────────┘  │
                                            └──────────────────────────────────┘
```

---

## 🖥️ Prérequis

Installer les outils suivants sur votre **PC local** :

```bash
# VirtualBox et Vagrant (pour la VM cible)
sudo apt-get install -y virtualbox vagrant

# Node.js 18+ (pour le dashboard)
# → https://nodejs.org/ ou via nvm

# Outils d'attaque
sudo apt-get install -y nmap hydra hping3 sshpass python3
```

---

## 🚀 Démarrage Rapide

### Étape 1 : Installer les dépendances du dashboard

```bash
cd server
npm install
```

### Étape 2 : Lancer le Dashboard (Terminal 1)

```bash
cd server
npm start
# ✅ Dashboard disponible sur http://localhost:3000
```

### Étape 3 : Lancer la VM Vagrant (Terminal 2)

```bash
# Depuis la racine du projet
vagrant up ids-target
```

> ⏱️ **Premier lancement :** ~10-15 min (téléchargement Ubuntu + provisioning).
> La VM va automatiquement :
> - Installer Ubuntu 22.04
> - Configurer Nginx, SSH, fail2ban, auditd
> - Installer Snort IDS avec des règles personnalisées
> - Déployer et démarrer l'agent IDS
> - L'agent enverra les alertes au dashboard sur votre PC

### Étape 4 : Lancer les Attaques ! (Terminal 3)

```bash
cd attacks
chmod +x *.sh

# 🚀 Lancer TOUTES les attaques :
bash run_all_attacks.sh 192.168.56.10

# ─── OU lancer une attaque spécifique : ───

# 🔍 Scan de ports
bash port_scan.sh 192.168.56.10

# 🔨 Force brute SSH
bash brute_force.sh 192.168.56.10 testuser

# 💣 Simulation DoS (15 secondes)
bash dos_attack.sh 192.168.56.10 15

# 💉 Injection SQL (28 payloads)
python3 sql_injection.py 192.168.56.10

# ⚠️ Attaque XSS (25 payloads)
python3 xss_test.py 192.168.56.10

# 📂 Traversée de répertoire (35 payloads)
python3 directory_traversal.py 192.168.56.10
```

### Étape 5 : Voir les Résultats 🎯

Ouvrez votre navigateur sur :

```
http://localhost:3000
```

Les alertes apparaissent en **temps réel** au fur et à mesure que les attaques sont détectées !

---

## 🧪 Mode Test Rapide (sans Vagrant)

Si vous voulez tester le dashboard **sans lancer la VM Vagrant** :

```bash
# Terminal 1 : Dashboard
cd server && npm start

# Terminal 2 : Simulateur d'alertes
python3 attacks/simulate_alerts.py localhost 3000
# → Envoie 24 alertes simulées au dashboard
```

---

## 📁 Structure du Projet

```
IDS-Arovo/
│
├── Vagrantfile                          # Configuration de la VM cible
│
├── vagrant/provision/                   # Fichiers de provisioning VM
│   ├── setup.sh                         # Installation de base (Nginx, SSH, etc.)
│   ├── install_ids.sh                   # Installation Snort + règles personnalisées
│   ├── ids_agent.py                     # Agent IDS Python (6 monitors)
│   ├── ids_config.json                  # Configuration de l'agent
│   └── ids_agent.service               # Service systemd pour l'agent
│
├── server/                              # Dashboard Web (sur le PC local)
│   ├── package.json                     # Dépendances Node.js
│   ├── server.js                        # Backend Express + Socket.IO
│   └── public/
│       ├── index.html                   # Interface du tableau de bord
│       ├── css/style.css                # Thème dark premium
│       └── js/app.js                    # Logique temps réel (français)
│
├── attacks/                             # Scripts d'attaque (depuis le PC local)
│   ├── run_all_attacks.sh               # Lanceur principal (6 attaques)
│   ├── port_scan.sh                     # Scan nmap (SYN, FIN, XMAS, NULL)
│   ├── brute_force.sh                   # Force brute SSH (hydra/sshpass)
│   ├── dos_attack.sh                    # Simulation DoS (ICMP, SYN, UDP)
│   ├── sql_injection.py                 # Injection SQL (28 payloads)
│   ├── xss_test.py                      # Attaque XSS (25 payloads)
│   ├── directory_traversal.py           # Traversée répertoire (35 payloads)
│   └── simulate_alerts.py              # Simulateur (test sans VM)
│
└── README.md
```

---

## 🛡️ Monitors de l'Agent IDS

L'agent IDS tourne dans la VM et surveille 6 sources :

| # | Monitor | Ce qu'il Détecte |
|---|---------|------------------|
| 1 | **AuthLogMonitor** | Échecs de connexion, force brute, accès root, sudo |
| 2 | **WebLogMonitor** | Injection SQL, XSS, traversée de répertoire, DoS, scanners |
| 3 | **SnortMonitor** | Scan de ports, SYN flood, ICMP flood, shells inversés |
| 4 | **FileIntegrityMonitor** | Modification de /etc/passwd, /etc/shadow, config SSH |
| 5 | **NetworkMonitor** | Connexions suspectes (ports 4444, 5555, 31337, etc.) |
| 6 | **SystemMonitor** | CPU anormal (>90%), mémoire (>90%), disque (>90%) |

---

## 🎯 Scripts d'Attaque

| Script | Type d'Attaque | Outil | Payloads |
|--------|---------------|-------|----------|
| `port_scan.sh` | Scan de ports (SYN, FIN, XMAS, NULL) | nmap | 5 scans |
| `brute_force.sh` | Force brute SSH | hydra / sshpass | 25 mots de passe |
| `dos_attack.sh` | DoS (ICMP, SYN, UDP, HTTP flood) | hping3 / ping | 4 attaques |
| `sql_injection.py` | Injection SQL | Python HTTP | 28 payloads |
| `xss_test.py` | Cross-Site Scripting | Python HTTP | 25 payloads |
| `directory_traversal.py` | Traversée de répertoire | Python HTTP | 35 payloads |

---

## 🎨 Fonctionnalités du Dashboard

- ⚡ **Alertes en temps réel** via WebSocket (Socket.IO)
- 📊 **Statistiques** par sévérité avec anneaux animés
- 📈 **Chronologie** des alertes (graphique canvas en direct)
- 🎯 **Distribution** des types d'attaques
- 👤 **Classement** des attaquants (par adresse IP)
- 🔍 **Filtrage** par sévérité (Critique → Info)
- 🔔 **Notifications toast** pour alertes critiques/élevées
- 🔊 **Alertes audio** avec tonalités différentes par sévérité
- 📋 **Détails JSON** au clic sur chaque alerte
- 🌙 **Thème dark** premium avec animations glassmorphism
- 📱 **Design responsive** (compatible mobile)
- 🇫🇷 **Interface entièrement en français**

---

## 🔧 Commandes Vagrant Utiles

```bash
# Démarrer la VM
vagrant up ids-target

# Se connecter à la VM via SSH
vagrant ssh ids-target

# Vérifier le statut de l'agent IDS (dans la VM)
vagrant ssh ids-target -c "sudo systemctl status ids_agent"

# Voir les logs de l'agent IDS (dans la VM)
vagrant ssh ids-target -c "sudo journalctl -u ids_agent -f"

# Redémarrer l'agent IDS
vagrant ssh ids-target -c "sudo systemctl restart ids_agent"

# Arrêter la VM
vagrant halt ids-target

# Détruire la VM (pour recommencer à zéro)
vagrant destroy ids-target
```

---

## 🐛 Dépannage

| Problème | Solution |
|----------|----------|
| La VM ne démarre pas | Vérifier que VirtualBox est installé : `vboxmanage --version` |
| Pas d'alertes sur le dashboard | Vérifier l'agent : `vagrant ssh ids-target -c "sudo systemctl status ids_agent"` |
| Erreur de réseau VM | Vérifier l'IP : `vagrant ssh ids-target -c "ip addr show"` |
| Dashboard inaccessible | Vérifier que le serveur tourne : `curl http://localhost:3000/api/health` |
| Scripts d'attaque bloqués | Installer les outils : `sudo apt-get install nmap hydra hping3` |

---

## ⚠️ Avertissement

Ce projet est à usage **éducatif et de test uniquement**. Les attaques sont dirigées contre une VM locale que vous contrôlez. N'utilisez jamais ces outils contre des systèmes sans autorisation explicite.

---

## 📜 Licence

MIT License
