import socket
from config import HOST, PORT
from dh_key_exchange import (
    generate_dh_key_pair, serialize_public_key, 
    derive_session_keys, deserialize_parameters
)
from protocol import (
    MSG_CLIENT_HELLO, MSG_SERVER_HELLO, MSG_CERTIFICATE, 
    MSG_FINISHED, MSG_APPLICATION_DATA,
    send_message, receive_message
)
from crypto_utils import encrypt_message, decrypt_message

def main():
    # Étape 1 : Créer le socket serveur
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((HOST, PORT))
    server_socket.listen(1)
    print(f"[Server] Écoute sur {HOST}:{PORT}")
    
    while True:
        conn, addr = server_socket.accept()
        print(f"[Server] Connexion de {addr}")
        
        try:
            # Étape 2 : Recevoir ClientHello
            msg_type, payload = receive_message(conn)
            if msg_type != MSG_CLIENT_HELLO:
                raise ValueError("ClientHello attendu")
            
            # Extraire les paramètres DH et la clé publique du client
            parts = payload.split(b'|||')
            if len(parts) != 2:
                raise ValueError("Format ClientHello invalide")
            
            params_bytes, client_pub_bytes = parts
            print("[Server] ClientHello reçu")
            
            # Étape 3 : Désérialiser les paramètres et générer la paire de clés serveur
            print("[Server] Génération de la paire de clés DH...")
            parameters = deserialize_parameters(params_bytes)
            priv_s, pub_s = generate_dh_key_pair(parameters)
            pub_s_bytes = serialize_public_key(pub_s)
            
            # Étape 4 : Envoyer ServerHello
            send_message(conn, MSG_SERVER_HELLO, pub_s_bytes)
            print("[Server] ServerHello envoyé")
            
            # Étape 5 : Envoyer Certificate (pseudo-certificat)
            certificate = "CN=MiniTLS-Server,O=MiniTLS-CA,C=MA"
            send_message(conn, MSG_CERTIFICATE, certificate.encode())
            print("[Server] Certificat envoyé")
            
            # Étape 6 : Dériver les clés de session
            print("[Server] Dérivation des clés de session...")
            aes_key, hmac_key = derive_session_keys(priv_s, client_pub_bytes)
            print(f"[Server] Clés dérivées - AES: {aes_key.hex()[:16]}..., HMAC: {hmac_key.hex()[:16]}...")
            
            # Étape 7 : Recevoir Finished du client
            msg_type, payload = receive_message(conn)
            if msg_type != MSG_FINISHED:
                raise ValueError("Finished attendu")
            print(f"[Server] Finished reçu : {payload.decode()}")
            
            # Étape 8 : Envoyer Finished
            finished_payload = b"SERVER_FINISHED"
            send_message(conn, MSG_FINISHED, finished_payload)
            print("[Server] Finished envoyé")
            
            print("\n" + "="*50)
            print("🔒 HANDSHAKE TERMINÉ - Canal sécurisé établi")
            print("="*50 + "\n")
            
            # Étape 9 : Communication chiffrée
            while True:
                # Recevoir message chiffré
                msg_type, encrypted_data = receive_message(conn)
                if msg_type != MSG_APPLICATION_DATA:
                    print("[Server] Type de message inattendu")
                    break
                
                # Déchiffrer (avec clé HMAC)
                decrypted = decrypt_message(aes_key, encrypted_data, hmac_key)
                message_text = decrypted.decode()
                print(f"[Server] Message reçu : {message_text}")
                
                # Envoyer une réponse chiffrée (remplacer "serveur" par "client")
                if "serveur" in message_text.lower():
                    response = message_text.replace("serveur", "client").replace("Serveur", "Client")
                else:
                    response = f"Echo: {message_text}"
                
                encrypted_response = encrypt_message(aes_key, response.encode(), hmac_key)
                send_message(conn, MSG_APPLICATION_DATA, encrypted_response)
                print(f"[Server] Réponse envoyée : {response}")
        
        except Exception as e:
            print(f"[Server] Erreur : {e}")
            import traceback
            traceback.print_exc()
        finally:
            conn.close()
            print("[Server] Connexion fermée\n")

if __name__ == "__main__":
    main()
