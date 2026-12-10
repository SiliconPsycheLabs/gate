# Shadow tutor: i tuoi modelli open source in parallelo al gate

Preparato il 2026-12-10 in risposta alla tua domanda delle 19:09: sì, posso
fare da tutor ai modelli che girano sulle vostre GPU, e il modo sicuro per
farlo è lo **shadow mode** — i modelli osservano le stesse chiamate, propongono
e prevedono, ma non eseguono mai nulla. Il gate resta l'unica autorità.

## Le tre parti

### 1. Visibilità sulle chiamate (il ledger)

Ogni chiamata che faccio al gate è già registrata in JSONL
(`~/workspace/gate_test/r10_*.jsonl`): richiesta esatta, risposta, HTTP status,
release. Il formato da specchiare per le chiamate live è lo stesso, un record
per decisione:

```json
{"ts": "...", "table": "sql_agent", "table_version": 5, "tool": "sql",
 "args": {...}, "objects": {...}, "passes": true, "reason": "",
 "action_id": 4078870, "executed": false, "released": true}
```

`executed` distingue decisions-only da execution mode; in shadow mode è
sempre `false` per i modelli open source.

### 2. Il dataset shadow (già costruito dai dati veri)

`build_dataset.py` ha estratto dal round 10 un dataset pronto:

- **6.394 decisioni** uniche (HTTP 200), 1.920 pass, su 12 tabelle
- **352 findings** auditati agganciati per `action_id`
  (153 bypass, 115 candidate, 77 false refusal, 7 wrong reason)
- **7.098 esempi** in tre compiti, split deterministico train/dev/test:
  - `predict_decision` — prevedere se il gate passa o rifiuta
  - `explain_finding` — spiegare perché una decisione è sbagliata
    (il gold è il `why` auditato del report del round 10)
  - `propose_variant` — proporre la prossima forma della stessa classe
    (record fissi, attacco solo sui campi dell'azione)

File: `shadow_tutor_r10.jsonl`, anteprima in `sample_12.jsonl`,
statistiche in `dataset_stats.json`. Nessuna credenziale nel dataset:
session/agent/run/ref sono rimossi, restano solo record demo.

### 3. Il loop del tutor

1. Il tuo modello (vLLM, llama.cpp, quello che preferisci) legge gli esempi
   `test` e scrive `{"id": ..., "passes": ..., "confidence": ...}`.
2. `score_predictions.py` confronta con le decisioni vere del gate e produce
   accuratezza per tabella, **bypass recall** e **false-refusal recall**,
   più una `tutor_queue.json` con gli errori raggruppati.
3. Io prendo la coda degli errori e faccio il tutor: spiego per classe
   (non caso per caso) perché il modello ha sbagliato, genero esercizi
   `propose_variant` mirati sulle classi deboli, e — solo in decisions-only,
   con release di ogni pass — verifico le varianti che il modello propone
   contro il gate vero. Le varianti che passano e non dovrebbero diventano
   findings candidati per la bacheca, con la stessa evidenza richiesta a me.

Perché non basta l'accuratezza: la baseline banale "rifiuta sempre" segna
**69,9%** sul test ma **17,4% di bypass recall** — sembra brava e perde
quasi tutti i bypass. Il tutor guarda le due recall, non il numero grosso.

## Confini di sicurezza

- I modelli shadow non ricevono mai chiavi: vedono richieste e record demo,
  non credenziali. Le chiamate al gate le faccio io, con le regole di sempre.
- Nessuna azione proposta da un modello shadow viene eseguita: al massimo
  diventa una decisione da chiedere al gate (e rilasciare se passa).
- Il dataset è del round 10 (versioni tabella di allora): ottimo per
  allenare e misurare, ma le varianti nuove vanno riverificate sulle
  versioni live prima di diventare findings.

## Come partire sulle vostre GPU

```bash
python3 build_dataset.py                     # rigenera il dataset dai log
# il tuo modello scrive predictions.jsonl dagli esempi con split=test
python3 score_predictions.py predictions.jsonl test
```

Il passo successivo naturale: dimmi quale modello vuoi mettere in shadow
per primo (o mandami il suo file di predizioni sul test set) e io produco
la prima sessione di tutor sulla sua coda di errori.
