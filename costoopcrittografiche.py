"""
crypto_benchmarks.py

Script di benchmark quantitativo per valutare le prestazioni computazionali
delle componenti crittografiche del prototipo di voto elettronico.

Fornisce metriche dettagliate sui tempi di esecuzione per:
1. Generazione chiavi RSA-2048
2. Firma digitale PSS del Token
3. Cifratura ibrida della scheda (Client)
4. Verifica della firma e controllo di freschezza (Election Server)
5. Decifratura ibrida e scrutinio (Tallying Server)

"""

import time
import os
import json
from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature

# 1. Benchmark Generazione Chiavi RSA-2048
def benchmark_key_generation(iterations=50):

    #Misura il tempo medio per generare una coppia di chiavi RSA-2048.

    #Questa operazione è la più onerosa e viene eseguita una tantum
    #all'inizializzazione dei server (Auth, Election, Tally).


    start_time = time.perf_counter()
    for _ in range(iterations):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    end_time = time.perf_counter()
    return ((end_time - start_time) / iterations) * 1000  # Risultato in millisecondi

# 2. Benchmark Firma Digitale del Token
def benchmark_signature(private_key, token_bytes, iterations=1000):

    #Misura il tempo medio di firma digitale RSA-PSS.

    #Simula il carico sull'Authentication Server quando rilascia i token
    #firmati agli studenti che effettuano l'accesso.

    start_time = time.perf_counter()
    for _ in range(iterations):
        signature = private_key.sign(
            token_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
    end_time = time.perf_counter()
    return ((end_time - start_time) / iterations) * 1000

# 3. Benchmark Cifratura Ibrida (Client)
def benchmark_hybrid_encryption(public_key, ballot_bytes, iterations=1000):

    #Misura il tempo di cifratura ibrida (AES-GCM a 256 bit + RSA-OAEP).

    #Simula l'operazione eseguita dal dispositivo del votante (Client)
    #per proteggere la riservatezza della scheda elettorale prima dell'invio.

    start_time = time.perf_counter()
    for _ in range(iterations):
        aes_key = os.urandom(32)
        aesgcm = AESGCM(aes_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, ballot_bytes, None)
        encrypted_aes_key = public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    end_time = time.perf_counter()
    return ((end_time - start_time) / iterations) * 1000

# 4. Benchmark Verifica Token (Election Server)
def benchmark_verification_and_freshness(public_key, signature, token_bytes, iterations=1000):

    # Misura il tempo di verifica di un token (Verifica RSA-PSS + Parsing JSON + Validazione logica).

    # Simula l'impatto prestazionale sull'Election Server per ogni voto ricevuto.
    # È una metrica critica per valutare la resistenza a transazioni massive (DDoS).

    start_time = time.perf_counter()
    for _ in range(iterations):
        try:
            public_key.verify(
                signature,
                token_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
        except InvalidSignature:
            pass

        token_data = json.loads(token_bytes.decode('utf-8'))
        token_time = datetime.fromisoformat(token_data["timestamp"])
        now = datetime.now(timezone.utc)
        is_fresh = (now - token_time) < timedelta(minutes=5)
        nonce_valido = len(token_data["nonce"]) > 0

    end_time = time.perf_counter()
    return ((end_time - start_time) / iterations) * 1000

# 5. Benchmark Decifratura Ibrida (Tallying Server)
def benchmark_hybrid_decryption(private_key, encrypted_aes_key, nonce, ciphertext, iterations=1000):

    #Misura il tempo di decifratura ibrida (Decapsulamento RSA-OAEP + Decifratura simmetrica AES-GCM).

    #Simula l'onere computazionale in carico al Tallying Server durante
    #la fase finale di scrutinio di massa delle schede elettorali.

    start_time = time.perf_counter()
    for _ in range(iterations):
        decrypted_aes_key = private_key.decrypt(
            encrypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        aesgcm = AESGCM(decrypted_aes_key)
        decrypted_ballot = aesgcm.decrypt(nonce, ciphertext, None)
    end_time = time.perf_counter()
    return ((end_time - start_time) / iterations) * 1000

# Esecuzione e raccolta dati
if __name__ == "__main__":
    print("Inizio benchmark crittografici...\n")

    # Generazione chiavi e dati di test
    server_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_public_key = server_private_key.public_key()

    scheda_elettorale_bytes = b"VOTO: CANDIDATO_A; ID_SCHEDA: 987654321"

    token_dict = {
        "voter_id": "USR-10293",
        "nonce": os.urandom(16).hex(),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
    token_bytes = json.dumps(token_dict).encode('utf-8')

    firma_token = server_private_key.sign(
        token_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

    aes_key_test = os.urandom(32)
    nonce_test = os.urandom(12)
    ciphertext_test = AESGCM(aes_key_test).encrypt(nonce_test, scheda_elettorale_bytes, None)
    encrypted_aes_key_test = server_public_key.encrypt(
        aes_key_test,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    # --- Stampe dei risultati ---
    print("1. Generazione Chiavi RSA-2048 (50 iterazioni)...")
    tempo_chiavi = benchmark_key_generation(iterations=50)
    print(f"   -> Tempo medio: {tempo_chiavi:.3f} ms\n")

    print("2. Firma Digitale del Token (1000 iterazioni)...")
    tempo_firma = benchmark_signature(server_private_key, token_bytes, iterations=1000)
    print(f"   -> Tempo medio: {tempo_firma:.3f} ms\n")

    print("3. Cifratura Ibrida (Client-side) - 1000 iterazioni...")
    tempo_enc = benchmark_hybrid_encryption(server_public_key, scheda_elettorale_bytes, iterations=1000)
    print(f"   -> Tempo medio per cifratura scheda: {tempo_enc:.3f} ms\n")

    print("4. Verifica Firma e Freschezza (Election Server) - 1000 iterazioni...")
    tempo_ver = benchmark_verification_and_freshness(server_public_key, firma_token, token_bytes, iterations=1000)
    print(f"   -> Tempo medio per verifica token: {tempo_ver:.3f} ms\n")

    print("5. Decifratura Ibrida (Tallying Server) - 1000 iterazioni...")
    tempo_dec = benchmark_hybrid_decryption(server_private_key, encrypted_aes_key_test, nonce_test, ciphertext_test, iterations=1000)
    print(f"   -> Tempo medio per decifratura e scrutinio scheda: {tempo_dec:.3f} ms\n")

    print("Benchmark completati.")
