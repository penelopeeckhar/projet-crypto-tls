import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hmac, hashes

AES_IV_SIZE = 12
HMAC_KEY_SIZE = 32
HMAC_LEN = 32

def encrypt_and_mac(aes_key, hmac_key, plaintext):
    """
    Chiffre avec AES-GCM et ajoute un HMAC pour l'authentification
    Format: [nonce:12][ciphertext:N][mac:32]
    """
    nonce = os.urandom(AES_IV_SIZE)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    
    # Calculer HMAC sur nonce + ciphertext
    h = hmac.HMAC(hmac_key, hashes.SHA256())
    h.update(nonce + ciphertext)
    mac = h.finalize()
    
    return nonce + ciphertext + mac

def verify_and_decrypt(aes_key, hmac_key, data):
    """
    Vérifie le HMAC et déchiffre avec AES-GCM
    """
    if len(data) < AES_IV_SIZE + HMAC_LEN + 1:
        raise ValueError("Message trop court")
    
    # Extraire les parties
    nonce = data[:AES_IV_SIZE]
    mac = data[-HMAC_LEN:]
    ciphertext = data[AES_IV_SIZE:-HMAC_LEN]
    
    # Vérifier HMAC
    h = hmac.HMAC(hmac_key, hashes.SHA256())
    h.update(nonce + ciphertext)
    h.verify(mac)
    
    # Déchiffrer
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ciphertext, None)

# Alias pour compatibilité avec client.py et server.py
def encrypt_message(aes_key, plaintext, hmac_key=None):
    """
    Wrapper pour encrypt_and_mac
    Si hmac_key n'est pas fourni, on utilise aes_key (pas idéal mais simplifié)
    """
    if hmac_key is None:
        # Pour simplifier, on dérive une clé HMAC depuis aes_key
        # Dans un vrai système, on devrait toujours avoir des clés séparées
        hmac_key = aes_key
    return encrypt_and_mac(aes_key, hmac_key, plaintext)

def decrypt_message(aes_key, ciphertext, hmac_key=None):
    """
    Wrapper pour verify_and_decrypt
    """
    if hmac_key is None:
        hmac_key = aes_key
    return verify_and_decrypt(aes_key, hmac_key, ciphertext)

# Fonctions utilitaires pour socket (optionnelles, non utilisées actuellement)
def send_msg(sock, data):
    """Envoie un message avec préfixe de longueur"""
    sock.sendall(struct.pack(">I", len(data)) + data)

def recv_msg(sock):
    """Reçoit un message avec préfixe de longueur"""
    header = sock.recv(4)
    if not header:
        return None
    length = struct.unpack(">I", header)[0]
    chunks = []
    received = 0
    while received < length:
        chunk = sock.recv(min(4096, length - received))
        if not chunk:
            raise ConnectionError("Socket closed")
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)
