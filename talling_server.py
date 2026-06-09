import os
from crypto_utils import load_private_key

# 1. Recupera la passphrase in modo sicuro dalle variabili d'ambiente del sistema
# Se usi un file .env, puoi usare la libreria 'python-dotenv' per caricarla automaticamente
TALLY_PASSPHRASE = os.getenv("TALLY_KEY_PASSWORD")

if not TALLY_PASSPHRASE:
    print("ATTENZIONE: Variabile d'ambiente TALLY_KEY_PASSWORD non impostata!")

# 2. Passa la chiave e la password a crypto_utils
try:
    SK_tally = load_private_key("chiavi/tally_private.pem", password=TALLY_PASSPHRASE)
    print("Chiave privata del Tally caricata correttamente.")
except Exception as e:
    print(class__=f"Errore nel caricamento della chiave (Passphrase errata?): {e}")
