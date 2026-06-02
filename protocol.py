import struct

# Types de messages
MSG_CLIENT_HELLO = 0x01
MSG_SERVER_HELLO = 0x02
MSG_CERTIFICATE = 0x03
MSG_FINISHED = 0x04
MSG_APPLICATION_DATA = 0x05

def serialize_message(msg_type, payload):
    """
    Format: [type:1 byte][length:4 bytes][payload:N bytes]
    """
    payload_bytes = payload.encode() if isinstance(payload, str) else payload
    length = len(payload_bytes)
    # 'B' = unsigned char (1 byte), 'I' = unsigned int (4 bytes)
    header = struct.pack('!BI', msg_type, length)
    return header + payload_bytes

def deserialize_message(data):
    """
    Extrait le type de message et le payload
    """
    if len(data) < 5:
        raise ValueError("Message trop court")
    
    msg_type, length = struct.unpack('!BI', data[:5])
    payload = data[5:5+length]
    
    if len(payload) != length:
        raise ValueError("Payload incomplet")
    
    return msg_type, payload

def receive_message(sock):
    """
    Reçoit un message complet du socket
    """
    # D'abord, lire l'en-tête (5 bytes)
    header = b''
    while len(header) < 5:
        chunk = sock.recv(5 - len(header))
        if not chunk:
            raise ConnectionError("Connexion fermée pendant la lecture de l'en-tête")
        header += chunk
    
    msg_type, length = struct.unpack('!BI', header)
    
    # Ensuite, lire le payload
    payload = b''
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            raise ConnectionError("Connexion fermée pendant la lecture du payload")
        payload += chunk
    
    return msg_type, payload

def send_message(sock, msg_type, payload):
    """
    Envoie un message complet au socket
    """
    message = serialize_message(msg_type, payload)
    sock.sendall(message)
