import os
import json
from datetime import datetime, timezone
from flask import Flask, request, jsonify

app = Flask(__name__)
DB_FILE = 'votes.json'

def load_votes():
    if os.path.exists(DB_FILE):
        try:
            with open(DB_FILE, 'r') as file:
                return json.load(file)
        except json.JSONDecodeError:
            return []
    return []

def save_votes(votes_list):
    with open(DB_FILE, 'w') as file:
        json.dump(votes_list, file, indent=4)

votes_db = load_votes()

@app.route('/cast_vote', methods=['POST'])
def cast_vote():
    data = request.get_json(silent=True)
    
    if not data:
        return jsonify({"error": "Payload vuoto o JSON non valido"}), 400
        
    # Validazione dei campi in base alla tua nuova struttura
    required_fields = ['pseudonym', 'encrypted_ballot']
    if not all(field in data for field in required_fields):
        return jsonify({"error": "Dati incompleti. Richiesti 'pseudonym' e 'encrypted_ballot'"}), 400
        
    # Validazione specifica per i metadati crittografici
    ballot = data['encrypted_ballot']
    if not all(k in ballot for k in ['encrypted_vote', 'encrypted_session_key', 'encryption_metadata']):
        return jsonify({"error": "Struttura crittografica del ballot non valida"}), 400

    pseudonym = data['pseudonym']
    
    # --- LOGICA DI REVOTING ---
    # Cerca se questo pseudonimo ha già votato in passato
    for old_vote in votes_db:
        if old_vote['pseudonym'] == pseudonym and old_vote['status'] == 'active':
            # Se esiste un voto attivo precedente, lo marchiamo come rimpiazzato ("replaced")
            old_vote['status'] = 'replaced'
            print(f"[REVOTING] Rilevato nuovo voto per {pseudonym}. Il voto precedente (ID: {old_vote['receipt_id']}) è stato disattivato.")

    # Genera i metadati per il NUOVO voto
    receipt_id = f"R{len(votes_db) + 1:03d}" # Genera R001, R002, ecc.
    current_timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    # Costruisce la nuova scheda elettorale da salvare
    new_vote_entry = {
        "pseudonym": pseudonym,
        "encrypted_ballot": ballot,
        "receipt_id": receipt_id,
        "timestamp": current_timestamp,
        "status": "active"  # Il nuovo voto parte sempre come attivo
    }
    
    # Aggiunge al database in memoria e salva su file
    votes_db.append(new_vote_entry)
    save_votes(votes_db)
    
    return jsonify({
        "status": "success",
        "message": "Voto registrato con successo",
        "receipt_id": receipt_id,
        "timestamp": current_timestamp
    }), 200

# Modifichiamo anche i risultati per contare solo i voti VALIDI (active)
@app.route('/results', methods=['GET'])
def get_results():
    # Filtra solo i voti che hanno status 'active'
    active_votes = [v for v in votes_db if v['status'] == 'active']
    return jsonify({
        "total_votes_received_including_replaced": len(votes_db),
        "total_active_votes": len(active_votes)
    }), 200

if __name__ == '__main__':
    app.run(host='localhost', port=5001, debug=True)
