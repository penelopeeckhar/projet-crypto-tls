from dh_key_exchange import generate_dh_key_pair, derive_shared_key, dh
from protocol import serialize_message, deserialize_message

# ===========================
# Generate DH parameters
# ===========================
parameters = dh.generate_parameters(generator=2, key_size=512)

# ===========================
# 1. CLIENT -> send ClientHello
# ===========================
client_priv, client_pub = generate_dh_key_pair(parameters)
client_hello = serialize_message("ClientHello", {
    "version": "MINI-TLS-1.0",
    "suite": "DH-AES-GCM-HMAC-SHA256",
    "dh_pub": client_pub
})
print("\n[Client] Sent ClientHello")

# ===========================
# 2. SERVER -> receive & respond with ServerHello + Certificate
# ===========================
msg_type, payload = deserialize_message(client_hello)
print(f"[Server] Received: {msg_type}")

server_priv, server_pub = generate_dh_key_pair(parameters)

server_hello = serialize_message("ServerHello", {
    "version": "MINI-TLS-1.0",
    "suite": "DH-AES-GCM-HMAC-SHA256",
    "dh_pub": server_pub
})
print("[Server] Sent ServerHello")

certificate = serialize_message("Certificate", {
    "server_pub": server_pub,
    "signature": b"FAKE_CA_SIGNATURE"
})
print("[Server] Sent Certificate")

# ===========================
# 3. CLIENT -> process ServerHello & derive shared key
# ===========================
msg_type, payload = deserialize_message(server_hello)
server_pub_received = payload["dh_pub"]
print("[Client] Received ServerHello")

msg_type, payload = deserialize_message(certificate)
print("[Client] Received Certificate")

shared_key_client = derive_shared_key(client_priv, server_pub_received)
print(f"[Client] Derived key: {shared_key_client.hex()[:32]}...")

# ===========================
# 4. SERVER -> derive shared key
# ===========================
shared_key_server = derive_shared_key(server_priv, client_pub)
print(f"[Server] Derived key: {shared_key_server.hex()[:32]}...")

# ===========================
# 5. VERIFY keys match
# ===========================
print("\n=== RESULT ===")
if shared_key_client == shared_key_server:
    print("SUCCESS: Client and Server share the SAME key!")
else:
    print("ERROR: Keys DO NOT match!")
