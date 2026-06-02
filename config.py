# config.py
# Paramètres globaux pour le mini-TLS

# Réseau
HOST = "127.0.0.1"      # Adresse d'écoute / connexion (localhost pour tests)
PORT = 4444             # Port TCP utilisé par le serveur

# Version du mini-protocole (utile pour logs / compat)
PROTOCOL_VERSION = "MINI-TLS-1.0"

# Paramètres Diffie-Hellman
# Taille en bits. 2048 est un bon compromis pédagogique/secure pour DH classique.
DH_KEY_SIZE = 2048

# Paramètres de dérivation de clé (HKDF)
HKDF_HASH = "SHA256"     # Algorithme de hachage pour HKDF

# Paramètres AES-GCM
AES_KEY_SIZE = 32        # 32 octets = 256 bits (taille de la clé AES)
AES_IV_SIZE = 12         # 12 octets (96 bits) : taille standard du nonce pour GCM
AES_TAG_SIZE = 16        # 16 octets (128 bits) : taille standard du tag GCM

# Paramètres HMAC (si vous l'utilisez en complément)
HMAC_KEY_SIZE = 32       # 32 octets = 256 bits
HMAC_HASH = "SHA256"     # Algorithme pour HMAC

# Paramètres pour le layer "record"
# (utiles si vous implémentez des en-têtes de record explicites)
RECORD_TYPE_HANDSHAKE = 0x16
RECORD_TYPE_APPLICATION = 0x17
RECORD_TYPE_ALERT = 0x15
RECORD_HEADER_SIZE = 5   # ex: 1 byte type + 2 bytes version + 2 bytes length (à adapter)

# Taille maximale recommandée pour lecture socket (en octets)
SOCKET_RECV_SIZE = 4096

# Logs / debug
DEBUG = True
