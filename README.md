# Mini-TLS — Projet pédagogique de cryptographie

Implémentation simplifiée d'un protocole inspiré de TLS, développée à des fins pédagogiques en Python.

## Fonctionnalités

- Échange de clés **Diffie-Hellman (DH 2048 bits)**
- Dérivation de clé avec **HKDF-SHA256**
- Chiffrement symétrique **AES-256-GCM**
- Handshake client/serveur sur TCP
- Architecture modulaire (protocole, crypto, handshake séparés)

## Structure du projet

```
mini_tls_project/
├── config.py           # Paramètres globaux (ports, tailles de clés, etc.)
├── crypto_utils.py     # Fonctions AES-GCM, HKDF
├── dh_key_exchange.py  # Échange de clés Diffie-Hellman
├── handshake.py        # Logique du handshake
├── protocol.py         # Sérialisation / désérialisation des messages
├── server.py           # Serveur TCP
└── client.py           # Client TCP
```

## Installation

```bash
# Cloner le dépôt
git clone https://github.com/<votre-username>/mini_tls_project.git
cd mini_tls_project

# Créer un environnement virtuel
python3 -m venv venv
source venv/bin/activate   # Linux/Mac
# ou : venv\Scripts\activate  (Windows)

# Installer les dépendances
pip install -r requirements.txt
```

## Utilisation

Ouvrir deux terminaux :

**Terminal 1 — Démarrer le serveur :**
```bash
python server.py
```

**Terminal 2 — Lancer le client :**
```bash
python client.py
```

## demo

Démonstration du projet : https://drive.google.com/file/d/1eExAa0o33u0wTNEOxvxauw11e1wI5MCP/view?usp=sharing

## Technologies utilisées

- Python 3.12
- [cryptography](https://cryptography.io/) — AES-GCM, HKDF, DH

## Avertissement

Ce projet est **pédagogique uniquement**. Il ne doit pas être utilisé en production.
