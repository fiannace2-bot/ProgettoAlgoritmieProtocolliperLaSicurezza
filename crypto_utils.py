import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def load_private_key(path: str):
    """Carica una chiave privata RSA da un file PEM."""

    password_bytes = password.encode('utf-8') if password else None

    with open(path, "rb") as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=password_bytes  # Assumiamo che la chiave non sia protetta da password
        )
    return private_key

def load_public_key(path: str):
    """Carica una chiave pubblica RSA da un file PEM."""
    with open(path, "rb") as key_file:
        public_key = serialization.load_pem_public_key(key_file.read())
    return public_key

def sign_data(private_key, data) -> bytes:
    """Firma i dati usando la chiave privata RSA (con padding PSS e SHA-256)."""
    if isinstance(data, str):
        data = data.encode('utf-8')
    
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature

def verify_signature(public_key, data, signature) -> bool:
    """Verifica la firma digitale dei dati usando la chiave pubblica RSA."""
    if isinstance(data, str):
        data = data.encode('utf-8')
    
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

def encrypt_ballot(ballot, tally_public_key) -> dict:
    """
    Esegue la cifratura ibrida del ballot:
    1. Genera una chiave di sessione (K_session) casuale.
    2. Cifra il ballot con AES-GCM usando K_session.
    3. Cifra K_session con RSA-OAEP usando la chiave pubblica del Tally (PK_tally).
    4. Ritorna un dizionario contenente tutti gli elementi cifrati.
    """
    if isinstance(ballot, str):
        ballot = ballot.encode('utf-8')
        
    # 1. Genera K_session (AES-256 richiede 32 byte)
    k_session = os.urandom(32)
    
    # 2. Cifra il Ballot con AES-GCM
    nonce = os.urandom(12)  # Lunghezza standard per il nonce in AES-GCM
    cipher = Cipher(algorithms.AES(k_session), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(ballot) + encryptor.finalize()
    tag = encryptor.tag  # Tag di autenticazione per garantire l'integrità
    
    # 3. Cifra K_session con RSA-OAEP usando PK_tally
    encrypted_k_session = tally_public_key.encrypt(
        k_session,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # 4. Ritorna la struttura dati del Ballot Cifrato
    return {
        "encrypted_k_session": encrypted_k_session,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "tag": tag
    }

def decrypt_ballot(encrypted_ballot: dict, tally_private_key) -> str:
    """
    Decifra il ballot cifrato:
    1. Decifra K_session con RSA-OAEP usando la chiave privata del Tally (SK_tally).
    2. Usa K_session per decifrare il testo cifrato con AES-GCM.
    3. Ritorna il Ballot originale come stringa.
    """
    encrypted_k_session = encrypted_ballot["encrypted_k_session"]
    nonce = encrypted_ballot["nonce"]
    ciphertext = encrypted_ballot["ciphertext"]
    tag = encrypted_ballot["tag"]
    
    # 1. Decifra K_session con RSA-OAEP usando SK_tally
    k_session = tally_private_key.decrypt(
        encrypted_k_session,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # 2. Usa K_session per decifrare il voto (ciphertext)
    cipher = Cipher(algorithms.AES(k_session), modes.GCM(nonce, tag))
    decryptor = cipher.decryptor()
    ballot_bytes = decryptor.update(ciphertext) + decryptor.finalize()
    
    # 3. Ritorna il Ballot decodificato in stringa
    return ballot_bytes.decode('utf-8')

def hash_data(data) -> bytes:
    """Calcola l'hash SHA-256 dei dati forniti."""
    if isinstance(data, str):
        data = data.encode('utf-8')
    
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()

def generate_nonce(length: int = 16) -> bytes:
    """Genera un nonce crittograficamente sicuro di N byte."""
    return os.urandom(length)


print("programma eseguito")
