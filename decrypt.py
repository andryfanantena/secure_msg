import base64, json, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM 
from cryptography.hazmat.primitives.asymmetric import padding 
from cryptography.hazmat.primitives import hashes 
from verify import verify_signature 

# stockage persistant des nonces
NONCE_FILE = "nonces.json"
def load_nonces():
    try:
        with open(NONCE_FILE, "r") as f:
            return set(json.load(f))
    except:
        return set()
def save_nonces(nonces):
    with open(NONCE_FILE, "w") as f:
        json.dump(list(nonces), f)

def decrypt_message(packet: dict, private_key, sender_pub_key) -> str: 
    # contenu signé
    raw = json.dumps(
        {k: packet[k] for k in ["enc_aes_key","nonce","ciphertext","timestamp"]}
    ).encode()

    # vérification signature
    if not verify_signature(raw, packet['signature'], sender_pub_key):
        raise ValueError('Signature invalide — rejeté avant déchiffrement.')

    # protection replay
    used_nonces = load_nonces()
    nonce_str = packet['nonce']

    if nonce_str in used_nonces:
        raise ValueError("Replay attack détectée — nonce déjà utilisé")

    used_nonces.add(nonce_str)
    save_nonces(used_nonces)

    # vérification du temps (60s)
    current_time = time.time()
    if abs(current_time - packet['timestamp']) > 60:
        raise ValueError("Message expiré")

    # déchiffrement clé AES
    aes_key = private_key.decrypt(
        base64.b64decode(packet['enc_aes_key']),
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None))

    # déchiffrement message
    aesgcm     = AESGCM(aes_key)
    nonce      = base64.b64decode(packet['nonce'])
    ciphertext = base64.b64decode(packet['ciphertext'])

    return aesgcm.decrypt(nonce, ciphertext, None).decode()