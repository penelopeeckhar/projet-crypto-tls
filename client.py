import socket
from config import HOST, PORT
from dh_key_exchange import (
    generate_dh_parameters, generate_dh_key_pair, 
    serialize_public_key, derive_session_keys,
    serialize_parameters
)
from protocol import (
    MSG_CLIENT_HELLO, MSG_SERVER_HELLO, MSG_CERTIFICATE, 
    MSG_FINISHED, MSG_APPLICATION_DATA,
    send_message, receive_message
)
from crypto_utils import encrypt_message, decrypt_message

def main():
    # Étape 1 : Générer les paramètres DH
    print("[Client] Génération des paramètres DH...")
    parameters = generate_dh_parameters()
    
    # Étape 2 : Générer la paire de clés DH
    print("[Client] Génération de la paire de clés DH...")
    priv_c, pub_c = generate_dh_key_pair(parameters)
    pub_c_bytes = serialize_public_key(pub_c)
    params_bytes = serialize_parameters(parameters)
    
    # Étape 3 : Se connecter au serveur
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    print("[Client] Connecté au serveur")
    
    try:
        # Étape 4 : Envoyer ClientHello (paramètres DH + clé publique)
        client_hello_payload = params_bytes + b'|||' + pub_c_bytes
        send_message(sock, MSG_CLIENT_HELLO, client_hello_payload)
        print("[Client] ClientHello envoyé")
        
        # Étape 5 : Recevoir ServerHello
        msg_type, payload = receive_message(sock)
        if msg_type != MSG_SERVER_HELLO:
            raise ValueError("ServerHello attendu")
        server_pub_bytes = payload
        print("[Client] ServerHello reçu")
        
        # Étape 6 : Recevoir Certificate
        msg_type, payload = receive_message(sock)
        if msg_type != MSG_CERTIFICATE:
            raise ValueError("Certificate attendu")
        print(f"[Client] Certificat reçu : {payload.decode()}")
        
        # Étape 7 : Dériver les clés de session
        print("[Client] Dérivation des clés de session...")
        aes_key, hmac_key = derive_session_keys(priv_c, server_pub_bytes)
        print(f"[Client] Clés dérivées - AES: {aes_key.hex()[:16]}..., HMAC: {hmac_key.hex()[:16]}...")
        
        # Étape 8 : Envoyer Finished
        finished_payload = b"CLIENT_FINISHED"
        send_message(sock, MSG_FINISHED, finished_payload)
        print("[Client] Finished envoyé")
        
        # Étape 9 : Recevoir Finished du serveur
        msg_type, payload = receive_message(sock)
        if msg_type != MSG_FINISHED:
            raise ValueError("Finished attendu")
        print(f"[Client] Finished reçu : {payload.decode()}")
        
        print("\n" + "="*50)
        print("🔒 HANDSHAKE TERMINÉ - Canal sécurisé établi")
        print("="*50 + "\n")
        
        # Étape 10 : Communication chiffrée
        while True:
            message = input("[Client] Message à envoyer (ou 'quit' pour quitter) : ")
            if message.lower() == 'quit':
                break
            
            # Chiffrer et envoyer (avec clé HMAC)
            encrypted = encrypt_message(aes_key, message.encode(), hmac_key)
            send_message(sock, MSG_APPLICATION_DATA, encrypted)
            print("[Client] Message chiffré envoyé")
            
            # Recevoir et déchiffrer la réponse
            msg_type, encrypted_response = receive_message(sock)
            if msg_type != MSG_APPLICATION_DATA:
                print("[Client] Type de message inattendu")
                break
            
            decrypted = decrypt_message(aes_key, encrypted_response, hmac_key)
            print(f"[Client] Réponse du serveur : {decrypted.decode()}")
    
    except Exception as e:
        print(f"[Client] Erreur : {e}")
        import traceback
        traceback.print_exc()
    finally:
        sock.close()
        print("[Client] Connexion fermée")

if __name__ == "__main__":
    main()
