import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

def generate_and_save_keys(key_name):
    print(f"Generazione delle chiavi per: {key_name}...")
    
    # 1. Genera la chiave privata RSA
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    
    # 2. Deriva la chiave pubblica dalla privata
    public_key = private_key.public_key()
    
    # 3. Serializza e salva la chiave privata in formato PEM
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    with open(f"{key_name}_private.pem", "wb") as f:
        f.write(private_pem)
        
    # 4. Serializza e salva la chiave pubblica in formato PEM
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    with open(f"{key_name}_public.pem", "wb") as f:
        f.write(public_pem)
        
    print(f"Coppia di chiavi '{key_name}' salvata con successo!\n")

if __name__ == "__main__":
    # Lista delle tre entità per cui generare le chiavi
    entities = ["auth", "election", "tally"]
    
    for entity in entities:
        generate_and_save_keys(entity)
        
    print("🎉 Tutte le chiavi sono state generate nella cartella corrente!")
