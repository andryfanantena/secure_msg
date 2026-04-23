import argparse, json 
from keygen import generate_rsa_keys 
from encrypt import encrypt_message 
from decrypt import decrypt_message 
from sign import sign_message 
from load_keys import load_private, load_public 

p = argparse.ArgumentParser() 
p.add_argument('--action', choices=['keygen','send','receive'], required=True) 
p.add_argument('--msg', help='Message à envoyer') 
p.add_argument('--packet', help='Fichier JSON reçu') 
args = p.parse_args() 

if args.action == 'keygen': 
    generate_rsa_keys() 

elif args.action == 'send': 
    priv = load_private('private.pem') 
    pub  = load_public('public.pem') 

    pkt  = encrypt_message(args.msg, pub) 

    # inclure timestamp dans signature
    raw = json.dumps(
        {k: pkt[k] for k in ["enc_aes_key","nonce","ciphertext","timestamp"]}
    ).encode()

    pkt['signature'] = sign_message(raw, priv) 

    import os 
    if os.path.exists('msg.json'): 
        os.remove('msg.json') 
    with open('msg.json', 'w') as f: 
        json.dump(pkt, f, indent=2) 
    print('Message envoyé') 

elif args.action == 'receive': 
    priv = load_private('private.pem') 
    pub  = load_public('public.pem') 

    with open(args.packet) as f:
        pkt = json.load(f) 
    print('message reçu : ', decrypt_message(pkt, priv, pub))