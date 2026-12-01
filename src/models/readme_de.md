# Dokumentation: Transaktionsstruktur und Double-Spending-Erkennung

## 1. Motivation und Designziele

Die Transaktionsstruktur in `human_money_core` wurde entwickelt, um zwei Hauptziele zu erreichen:

- **Interne Integrität:** Die Historie innerhalb einer einzelnen Gutschein-Datei muss fälschungssicher und kryptographisch nachvollziehbar sein.

- **Globale Validierung:** Es muss möglich sein, eine externe (Layer 2) Infrastruktur zur Erkennung von Double-Spending aufzubauen. Dabei sollen die Anonymität der Nutzer und die Details der Gutscheine gewahrt bleiben, aber dennoch eine zeitliche Einordnung von Konflikten möglich sein.

Das Ergebnis ist eine mehrschichtige Sicherheitsarchitektur, die auf einer expliziten kryptographischen Verkettung und einem öffentlich prüfbaren Pedersen-VRF Shared-Signature-Trap (SST V5) sowie dem Fingerprint-Schema unter `HMC_TX_AUTH_V5` beruht.

---

## 2. On-Voucher-Integrität: Die `prev_hash`-Kette

Jede Transaktion ist über das Feld `prev_hash` untrennbar mit ihrem Vorgänger verbunden.

- **Init-Transaktion:** Die allererste Transaktion (`t_type: "init"`) ist ein Sonderfall. Ihr `prev_hash` ist der Hash über `voucher_id` und `voucher_nonce` (`hash(voucher_id_bytes || nonce_bytes)`). Dies verankert die gesamte Transaktionskette fest mit der Identität des Gutscheins.

- **Folgetransaktionen:** Bei jeder weiteren Transaktion ist `prev_hash` der Hash des gesamten, kanonisch serialisierten Vorgänger-Transaktionsobjekts.

Diese Verkettung stellt sicher, dass die Reihenfolge der Transaktionen nicht unbemerkt verändert und keine Transaktion aus der Mitte entfernt werden kann, ohne die Kette zu brechen.

---

## 3. Anatomie einer Transaktion

### Transaction ID (`t_id`)

Jede Transaktion besitzt eine eindeutige `t_id`. Diese wird berechnet, indem das Transaktionsobjekt selbst (mit temporär leeren `t_id`-, `sender_signature`-, `trap_data`-, `privacy_guard`- und `layer2_signature`-Feldern) kanonisch serialisiert und gehasht wird. Dies gibt jeder Transaktion eine von ihrem Inhalt abhängige, fälschungssichere Identität. Die Fallen-Daten hängen von `tau(ds_tag, t_id)` ab – daher muss `trap_data` zirkelfrei außerhalb des `t_id`-Preimage bleiben und wird stattdessen über `HMC_TX_AUTH_V5` gebunden.

### Transaction Signature (`sender_signature` / `layer2_signature`)

Die technische Autorisierung erfolgt über `layer2_signature` (ephemerer Schlüssel) unter dem Domain-Tag `HMC_TX_AUTH_V5`. Der Zeitstempel `t_time` ist **nicht** direkter Teil des Signatur-Payloads, sondern fließt über `t_id` (implizit) und `encrypted_timestamp` in den Digest ein. Das minimale signierte Objekt umfasst kanonisch längenpräfixiert:

```
HMC_TX_AUTH_V5 || layer2_voucher_id || challenge_ds_tag || t_id || sender_ephemeral_pub
               || commitment_c || trap_p || sigma_c || sigma_z_x || sigma_z_h
               || encrypted_timestamp || deletable_at || privacy_guard_hash
```

- **`layer2_voucher_id`**: Hex-ID für Spends, kanonisch `"none"` für Genesis (Vermeidung von Zirkularität).
- **`challenge_ds_tag`**: `t_id` für Genesis, `ds_tag` für Spends.
- **SST-V5-Beweis (`commitment_c`, `trap_p`, `sigma_c`, `sigma_z_x`, `sigma_z_h`)**: Öffentlich prüfbarer Pedersen-VRF-Sigma-Beweis (`"none"` nur für Genesis).
- **`privacy_guard_hash`**: `SHA3-256(Base64(privacy_guard))` bzw. Leerstring, bindet Guard-Äquivokation (`tau_i` bleibt bewusst unabhängig von `guard_hash`, damit eine Neukryptierung ehrlicher Hops keinen identitätsenttarnenden zweiten Fallen-Punkt erzeugt).

**Warum ist das sicher?** Da `t_time` Teil der Daten für `t_id` ist, ist der Zeitstempel über `t_id` implizit fälschungssicher gebunden. Alle weiteren Felder sind malleability-fest längenpräfixiert; jede Bit-Änderung invalidiert die Signatur.

---

## 4. Layer 2: Anonymisierte Double-Spending-Erkennung (V5 SST)

Die `human_money_core`-Bibliothek erlaubt einer übergeordneten Anwendung, eine globale Datenbank zur Betrugserkennung zu nutzen, ohne sensible Daten preiszugeben.

### Das Konzept des „Anonymen Fingerabdrucks“

Um einen Double-Spend global zu erkennen, muss ein Server wissen, ob ein Sender versucht, vom selben Zustand (`prev_hash`) zweimal auszugeben. Dafür wird ein anonymer Fingerabdruck erzeugt.

- **Fingerprint-ID:** `ds_tag = hash(prev_hash || sender_ephemeral_pub)` (SHA3 über die rohen 32-Byte-Hashes, längenpräfixiert via `get_hash_from_slices`). Die Bindung erfolgt **ausschließlich** an den **enthüllten Einmalschlüssel** `sender_ephemeral_pub`, **präfixunabhängig**. Unterschiedliche logische Präfixe (`creator:fY7@did:key:...` vs. `mobile:xyz@did:key:...`) leiten bereits unterschiedliche ephemere Schlüssel ab; das Präfix im Tag wäre redundant und würde Identity-Hopping ermöglichen.

- **Server-Upload (V5):** Ein Client lädt ein **`TransactionFingerprint`**-Objekt hoch. Schema (V5 SST):

  ```rust
  pub struct TransactionFingerprint {
      pub ds_tag: String,               // Base58, 32 Byte, hash(prev_hash || sender_ephemeral_pub)
      pub t_id: String,                 // Base58, 32 Byte
      pub encrypted_timestamp: u128,    // XOR-verschlüsselt, siehe unten
      pub layer2_signature: String,     // Base58, 64 Byte, über HMC_TX_AUTH_V5
      pub sender_ephemeral_pub: String, // Base58, 32 Byte, enthüllter Einmalschlüssel
      pub deletable_at: String,         // RFC3339; Wire: neutralisiert, lokal: +180 Tage
      pub commitment_c: String,         // Base58, 32 Byte, C = X + h*B ("none" nur für Genesis)
      pub trap_p: String,               // Base58, 32 Byte, P_i = x*(G + tau_i*H_mu) ("none" nur für Genesis)
      pub sigma_c: String,              // Base58, 32 Byte, Sigma Fiat-Shamir Challenge c
      pub sigma_z_x: String,            // Base58, 32 Byte, Sigma Antwort z_x
      pub sigma_z_h: String,            // Base58, 32 Byte, Sigma Antwort z_h
      pub layer2_voucher_id: String,    // Hex für Spends, "none" für Genesis
      pub privacy_guard_hash: String,   // Base58 SHA3-256 des Guards oder ""
      pub created_at_ms: u64,
  }
  ```

  Der Server kennt weder `prev_hash` noch Details zum Gutschein und kann `sender_id` nicht aus dem Hash rekonstruieren. Er sieht nur den deterministischen `ds_tag`.

- **TrapData (V5, on-chain):** Jede Spend-Transaktion trägt ihren öffentlich prüfbaren Pedersen-VRF-Sigma-Beweis:

  ```rust
  pub struct TrapData {
      pub ds_tag: String,       // identisch zum Fingerprint-ds_tag
      pub commitment_c: String, // Base58, 32 Byte, C = X + h*B
      pub trap_p: String,       // Base58, 32 Byte, P_i = x*(G + tau_i*H_mu)
      pub sigma_c: String,      // Base58, 32 Byte
      pub sigma_z_x: String,    // Base58, 32 Byte
      pub sigma_z_h: String,    // Base58, 32 Byte
  }
  ```

  Genesis-Transaktionen (`init`) tragen `trap_data: None`, aber öffentlich prüfbares `genesis_blinding_scalar` ($h_0$), sodass $E_0 = X_{\text{Creator}} + h_0 G$ und $C_0 = X_{\text{Creator}} + h_0 B$ verifiziert werden können. Ihre Fingerprints nutzen kanonisch `"none"` für die fünf Trap-Felder.

### Die Innovation: Der verschlüsselte Zeitstempel

Der Schlüssel ist der **verschlüsselte Zeitstempel**. Er löst das Dilemma, eine zeitliche Einordnung für Konflikte zu ermöglichen, ohne das Datum an den Server preiszugeben.

- **Verschlüsselung:** `encrypted_nanos = original_nanos ^ schlüssel` (XOR, `u128` little-endian).
- **Schlüsselableitung:** `schlüssel = hash(prev_hash || t_id)` (erste 128 Bit, rohe Bytes, SHA3).
- **Datenschutz:** Der Server kann nicht entschlüsseln, da `prev_hash` nicht im Fingerprint enthalten ist.
- **Beweisführung:** Ein Opfer mit `ProofOfDoubleSpend` besitzt `prev_hash`, `t_id_A` und `t_id_B` und rekonstruiert beide Schlüssel, entschlüsselt und vergleicht die Zeitstempel.

### V5 Shared-Signature Trap (Autonome Enttarnung ohne Opferzeugnis)

Das aktuelle Protokoll verwendet `HMC_TX_AUTH_V5`. Jeder Spend-Output ist doppelt verankert über `E = X + h*G` (`receiver_ephemeral_pub_hash` / `change_ephemeral_pub_hash`) und das Pedersen-Commitment `C = X + h*B` (`receiver_commitment_hash` / `change_commitment_hash`). Der pro-Hop-Sigma-Beweis beweist in Zero Knowledge für `(x, h)`, dass `E = (x+h)G`, `C = xG + hB` und `P_i = x*(G + tau_i*H_mu)` gelten, und schützt alle Nonces gehärtet deterministisch.

Da der Empfänger diesen Beweis auf jedem Hop `0..=k` öffentlich prüfen kann, ist ein Vorschalten ungültiger Zwischenhops ausgeschlossen. Bei einer Kollision desselben `(ds_tag, E, C)` mit zwei verschiedenen `t_id` extrahiert `extract_sst_v5_identity` ohne jegliches `VictimWitnessDisclosure` autonom den permanenten Punkt `X = x*G` und die zugehörige `did:key`.

`ProofOfDoubleSpend` transportiert die ursprünglichen Fingerprints (und optional `relay_evidence`). Beim Import werden Sigma-Beweise, `HMC_TX_AUTH_V5`-Signaturen, Input-Kontext und Commitment-Gleichheit `C_1 == C_2` erneut geprüft. Synthetische Transaktions-IDs oder Zeitangaben dürfen dabei keine fremden Gutscheine quarantänisieren.

---

## 5. Peer-to-Peer-Verbreitung (30/70 KISS-Immunsystem + Baustein A)

Neben der zentralisierten Erkennung über einen Layer-2-Server ermöglicht die Architektur eine dezentrale, rein Peer-to-Peer-basierte Verbreitung von Fingerprints über ein schlankes, budget-proportionales 30/70-Gossip-Protokoll:

### 1. Budget-Proportionalität
Pro versendetem Gutschein $V$ in einem Bündel werden:
- Maximal $V \times 10$ Standard-Fingerprints weitergeleitet (bei $V=0$ Handshake-Bundles gilt $v_{\text{eff}} = 1$, also 10 Standard-Fingerprints als Baseline-Austausch).
- Maximal $V \times 3$ Quarantäne-Paare übertragen (Notfall-Beweise lokaler oder weitergeleiteter Betrugsfälle).

### 2. DirectQueue (30 %) & Fresh Gossip Pool (70 %)
- **DirectQueue (30 % Spitzen + Baustein A Vorgänger)**: Eingehende Gutscheine reihen die Tip-Transaktion $Tx_N$ sowie bis zu $K = 8$ zufällig ausgewählte, bisher ungesehene Non-`init`-Vorgänger-Hops (auf 32 pro Bündel gedeckelt) in die `direct_queue` ein; sie werden garantiert an bis zu 3 verschiedene Empfänger weiterverteilt. Alle Hops wandern parallel in das passive Langzeit-Archiv `known_fingerprints.local_history`.
- **Fresh Gossip Pool (70 % Lotterie)**: Fremde Fingerprints im `fresh_gossip_pool` durchlaufen bei Zahlungen einen 70 % Bernoulli-Münzwurf. Fingerprints von Gutscheinen, die im aktuellen Bündel versendet werden, werden von der Lotterie verschont und verbleiben unberührt im Pool.

### 3. Quarantäne-Verbreitung (Origin & Relay)
- Lokale Betrugsfunde landen in der `quarantine_direct_queue` und werden $3\times$ garantiert an Peers weitergegeben.
- Weitergeleitete fremde Quarantäne-Paare landen im `quarantine_relay_pool` (70 % Lotterie).

### 4. Ingress-Gates & Validierung
- **V5 SST Authentifizierung**: Nur Fingerprints mit gültiger `HMC_TX_AUTH_V5`-Signatur, gültigem SST-V5-Sigma-Beweis und Spend-Typ (`commitment_c != "none"`) werden aufgenommen.
- **Wire-Deadline Neutralisierung**: Untrusted Wire-Deadlines werden auf dem Wire neutralisiert (`""`) und lokal einheitlich auf $+180$ Tage gesetzt (HMSEC-SA06-15).
- **Ingress Firewall**: Bündel mit mehr als $V \times 3$ Quarantäne-Paaren oder fehlerhaften Signaturen werden sofort hart abgewiesen (Fail-Closed).

---

## 6. Konfliktlösung: Die geteilte Strategie (Offline vs. Layer 2)

### Szenario A: Reine Offline-Erkennung (Heuristik: „Der Frühere gewinnt“)

Dies ist der Standardfall, wenn ein Wallet einen Konflikt lokal feststellt (z. B. durch Austausch von Fingerprints mit einem Peer), ohne ein Server-Urteil zu haben.

- **Aktion des Wallets:**
  1. Das Wallet entschlüsselt die Zeitstempel beider widersprüchlicher Transaktionen.
  2. Der Zweig mit dem **früheren Zeitstempel** bleibt `Active`.
  3. Der Zweig mit dem **späteren Zeitstempel** wird auf `VoucherStatus::Quarantined` gesetzt.

Die Heuristik wird nur auf **lokal gehaltene** Zweige oder durch `HMC_TX_AUTH_V5` selbstauthentifizierte fremde Fingerprints angewendet; unauthentifizierte Gossip-Gerüchte können die Offline-Entscheidung nicht gewinnen.

### Szenario B: Layer-2-gestützte Lösung (Autoritatives Urteil)

Tritt ein, wenn das Wallet einen `ProofOfDoubleSpend` mit signiertem `Layer2Verdict` verarbeitet. **Das Urteil des Servers hat immer Vorrang.**

- **Aktion des Wallets:**
  1. Verifikation der Signatur des `Layer2Verdict`.
  2. Der laut Urteil **gültige** Zweig wird `Active` (oder reaktiviert).
  3. Der **ungültige** Zweig wird `Quarantined` und erhält eine Sperr-Transaktion (`t_type: "block"`).

### Fazit

Das System kombiniert eine robuste, interne Kettenlogik mit einem öffentlich prüfbaren Pedersen-VRF SST-V5-Mechanismus unter `HMC_TX_AUTH_V5`. Jeder Hop ist einzeln in Zero Knowledge verifizierbar; zwei kollidierende Spends auf demselben `(ds_tag, E, C)` enttarnen den Täter autonom als `did:key`. Das Protokoll operiert offline mit deterministischer Heuristik und schaltet nahtlos auf autoritative L2-Sicherheit um, sobald höherwertige Informationen verfügbar sind.
