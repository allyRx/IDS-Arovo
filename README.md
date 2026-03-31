# 🛡️ IDS-Arovo — Système de Détection d'Intrusion

> Système de détection d'intrusion en temps réel avec agent de monitoring et tableau de bord de supervision. Conçu pour une démonstration sur **2 machines physiques distinctes** (Administrateur/Serveur vs Attaquant).

---

## 📋 Architecture (Scénario du Monde Réel)

Dans un contexte professionnel de sécurité, la logique est séparée de cette manière :

```
┌──────────────────────────────────┐        ┌───────────────────────────────────┐
│  MACHINE 1 : LE SERVEUR CIBLE    │        │  MACHINE 2 : LE HACKER (Attaquant)│
│  (Le système à protéger)         │        │  (Machine distante)               │
│  IP : 192.168.1.50               │        │  IP : 192.168.1.100               │
│                                  │        │                                   │
│  ┌────────────────────────────┐  │        │  ┌─────────────────────────────┐  │
│  │  🎯 Services Exposés       │◀─┼────────┼──│  🗡️ Scripts d'Attaque       │  │
│  │  • Nginx (port 80)         │  │réseau  │  │  • Scan (nmap)              │  │
│  │  • SSH (port 22)           │  │local   │  │  • Force brute SSH          │  │
│  └────────────────────────────┘  │        │  │  • Simulation DoS           │  │
│            │ surveille           │        │  │  • Injection SQL / XSS      │  │
│  ┌─────────▼──────────────────┐  │        │  └─────────────────────────────┘  │
│  │  🛡️ Agent IDS (Python)     │  │        │                                   │
│  │  Lit les logs locaux       │  │        └───────────────────────────────────┘
│  └─────────┬──────────────────┘  │        
│            │ envoie alerte       │        ┌───────────────────────────────────┐
│  ┌─────────▼──────────────────┐  │        │  💻 POSTE ADMINISTRATEUR (SOC)    │
│  │  📊 Dashboard Web (:5000)  │  │        │  (Le défenseur)                   │
│  │  Node.js + Socket.IO       │──┼────────┼─▶ Consulte :                      │
│  └────────────────────────────┘  │        │   http://192.168.1.50:5000        │
└──────────────────────────────────┘        └───────────────────────────────────┘
```

> **Explication** : Le Tableau de Bord (Dashboard) de sécurité fait partie de l'infrastructure de défense. Il est installé du côté du serveur cible (ou sur le réseau interne de l'entreprise). L'attaquant, lui, se trouve sur une autre machine à l'extérieur.

---

## 🖥️ Prérequis

### Sur la Machine 1 (Serveur Cible)
- Linux (Ubuntu/Debian) avec `sudo`
- **Node.js 18+** (pour l'affichage du de la console Dashboard)
- **Python 3** et pip (`sudo apt install python3 python3-pip`)
- Services installés : `sudo apt install nginx openssh-server`

### Sur la Machine 2 (Attaquant)
- Linux (Ubuntu/Debian) ou Kali Linux
- Outils réseau offensifs : `sudo apt-get install -y nmap hydra hping3 sshpass python3`

---

## 🚀 Installation & Déploiement

### ÉTAPE 1 : Configurer la **Machine 1 (Serveur Cible)**

1. **Cloner le projet sur le serveur :**
   ```bash
   git clone <votre-depot> IDS-Arovo
   cd IDS-Arovo
   ```

2. **Démarrer le Tableau de bord de sécurité (Le SOC) :**
   ```bash
   cd server
   npm install
   npm start
   # ✅ Le serveur d'alerte tourne désormais sur le port 5000 de votre cible.
   ```

3. **Lancer l'Agent IDS (Dans un autre terminal) :**
   Toujours sur la Machine 1, installez l'agent de monitoring.
   ```bash
   pip3 install requests psutil
   sudo python3 vagrant/provision/ids_agent.py --dashboard-url http://127.0.0.1:5000
   ```
   > *Note : L'agent surveille la propre machine et communique avec le dashboard localement via `127.0.0.1`.*

---

### ÉTAPE 2 : Préparer la **Machine 2 (Hacker)**

Vous n'avez besoin **que** du dossier `attacks/` sur cette machine !

1. **Récupérer les scripts d'attaque :**
   ```bash
   git clone <votre-depot> IDS-Arovo
   cd IDS-Arovo/attacks
   chmod +x *.sh *.py
   ```

---

### ÉTAPE 3 : La Démonstration (Soutenance)

La mise en scène est prête !

1. **Côté Administrateur (Défenseur) :** 
   Ouvrez un navigateur Web (depuis n'importe quel PC) et allez sur `http://IP_MACHINE_1:5000`.
   Vous êtes maintenant devant le centre de contrôle IDS.

2. **Côté Hacker (Machine 2) :**
   Lancez les attaques contre l'adresse IP de la Machine 1 (ex: `192.168.1.50`).
   ```bash
   # Lancer aléatoirement toutes les attaques :
   bash run_all_attacks.sh 192.168.1.50
   
   # Ou lancer les attaques manuellement :
   bash port_scan.sh 192.168.1.50
   python3 sql_injection.py 192.168.1.50
   bash brute_force.sh 192.168.1.50 testuser
   ```

3. **Le Résultat :** 
   L'écran du Défenseur (le Dashboard Web) va se mettre à sonner 🚨, affichant en rouge les alertes bloquées instantanément pendant que le Hacker croit agir en discrétion sur la page web.

---

## 🛡️ Fonctionnalités Implémentées (Pour le Rapport M2)

- **Analyse Temps Réel** : Communication fulgurante via les WebSockets (Socket.IO).
- **Moteur d'Analyse (Agent)** : Écrit en Python, il est modulaire et indépendant, traitant l'O/S, le réseau et les fichiers journaux.
- **Réduction du Faux Positif** : Les attaques sont qualifiées avec 5 niveaux de sévérité (CRITIQUE, ÉLEVÉ, MOYEN, FAIBLE, INFO).
- **Interface Next-Gen** : Conception "Dark Theme" moderne (Glassmorphism), affichage en Canvas de l'activité, alarmes sonores couplées à de la synthèse vocale prévenant l'administration avec le message « Danger ! ».

---

## 📜 Licence

Licence MIT. Ce projet a été réalisé dans un cadre universitaire pour consolider les notions de cyberdéfense (Blue Team) et de tests d'intrusion (Red Team).
