from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from config import DH_KEY_SIZE, AES_KEY_SIZE, HMAC_KEY_SIZE

# Génération des paramètres DH (à partager entre client et serveur)
def generate_dh_parameters():
    parameters = dh.generate_parameters(generator=2, key_size=DH_KEY_SIZE)
    return parameters

# Génération d'une paire de clés DH
def generate_dh_key_pair(parameters):
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()
    return private_key, public_key

# Sérialiser la clé publique en bytes
def serialize_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

# Désérialiser la clé publique depuis bytes
def deserialize_public_key(public_bytes):
    return serialization.load_pem_public_key(public_bytes)

# Sérialiser les paramètres DH
def serialize_parameters(parameters):
    return parameters.parameter_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.ParameterFormat.PKCS3
    )

# Désérialiser les paramètres DH
def deserialize_parameters(param_bytes):
    return serialization.load_pem_parameters(param_bytes)

# Dériver la clé partagée et générer les clés de session
def derive_session_keys(private_key, peer_public_key_bytes):
    # Désérialiser la clé publique du pair
    peer_public_key = deserialize_public_key(peer_public_key_bytes)
    
    # Calculer le secret partagé
    shared_key = private_key.exchange(peer_public_key)
    
    # Utiliser HKDF pour dériver les clés de session
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE + HMAC_KEY_SIZE,
        salt=None,
        info=b'mini-tls session keys',
    )
    key_material = hkdf.derive(shared_key)
    
    # Séparer les clés
    aes_key = key_material[:AES_KEY_SIZE]
    hmac_key = key_material[AES_KEY_SIZE:AES_KEY_SIZE + HMAC_KEY_SIZE]
    
    return aes_key, hmac_key
