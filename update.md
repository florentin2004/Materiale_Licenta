Iată secțiunea nouă, structurată exact cum ai cerut, gata de inserat în `flux.md`. Aceasta servește ca document de proiectare (design doc) pentru implementarea PoC-ului WhisperPair.

---

## 4. Plan: de la detecția actuală la dovada WhisperPair (brief pentru Qwen.ai)

### 4.1 Context scurt — ce face aplicația acum
Aplicația `BluetoothAuditor` (alpha01) este un auditor Bluetooth modular pe Windows/WinRT (.NET 10).
*   **Detecție Pasivă:** Scanează advertising BLE, extrage MAC, RSSI, Company IDs și UUID-uri de servicii. Parsează secțiunile `0x16` pentru a identifica serviciul Google Fast Pair (`0xFE2C`) și încearcă extragerea Model ID-ului.
*   **Triaj (ReconEngine):** Corelează semnalele pasive cu reguli din `vulnerabilities.json` (ex. `WHISPERPAIR-GFPS`). Acordă niveluri de încredere (`Candidat`, `Probabil`) bazate pe prezența UUID-urilor, vendor keywords și Model ID.
*   **Detecție Activă (Sondă Non-Invazivă):** La flag-ul `--active-scan`, se conectează GATT la ținte, enumeră serviciile și citește caracteristicile `Read` din serviciul `0xFE2C` fără pairing. Dacă reușește pe un dispozitiv neîmperecheat, setează flagul `FastPairUnauthenticatedReadConfirmed`, ridicând încrederea la `Probabil`.
*   **Limitare Actuală:** Aplicația detectează *susceptibilitatea* (configurare slabă), dar nu execută atacul complet de hijacking (WhisperPair) descris în paper-ul KU Leuven.

### 4.2 Ce avem vs. ce cere paperul (One Tap to Hijack Them All)

Paperul descrie un atac în 7 pași pentru a prelua controlul unui dispozitiv Fast Pair care nu este în mod de pairing. Iată alinierea cu codul nostru actual:

| Pas | Cerință Paper (§4.3 / §5) | Stare Cod Actual | Gap / De Implementat |
| :--- | :--- | :--- | :--- |
| **1** | **Obținere Model ID** (din advertising sau char `FE2C1233`) | Parțial. Extragem din advertising (`0x16`), dar valoarea e instabilă. Citirea din GATT lipsește. | Implementare citire robustă din `FE2C1233` dacă lipsește din adv. |
| **2** | **Cheie Publică Anti-Spoofing** asociată Model ID-ului | **Lipsește.** | Bază de date locală (`fastpair_models.json`) cu cheile publice cunoscute. |
| **3** | **ECDH secp256r1** + derivare cheie sesiune (SHA-256 → AES-128) | **Lipsește.** | Modul crypto pentru generare pereche efemeră și derivare cheie. |
| **4** | **Payload Criptat** (16 octeți: BLE Addr + Nonce + Flags) cifrat AES-128-ECB | **Lipsește.** | Construcție payload și criptare bloc. |
| **5** | **Scriere Key-based Pairing** pe char `FE2C1234` + activare notificări | **Lipsește.** | Modul de scriere GATT (`WriteValueAsync`) și ascultare răspuns. |
| **6** | **Interpretare Răspuns:** Provider trimite adresa BR/EDR dacă e vulnerabil | **Lipsește.** | Parsing notificare pentru extragerea adresei Classic. |
| **7** | **Attach BR/EDR** + Passkey + Account Key (Find My Device) | **Out of Scope.** | Prea complex/riscant pentru licență. Ne oprim la Pasul 6 ca dovadă. |

**UUID-urile Caracteristicilor Fast Pair (Serviciul `0xFE2C`):**
*   `FE2C1233-8366-4814-8EB0-01DE32100BEA`: **Model ID** (Read)
*   `FE2C1234-8366-4814-8EB0-01DE32100BEA`: **Key-based Pairing** (Write/Notify) ← *Ținta atacului*
*   `FE2C1235-8366-4814-8EB0-01DE32100BEA`: **Passkey** (Read/Notify)
*   `FE2C1236-8366-4814-8EB0-01DE32100BEA`: **Account Key** (Write)

### 4.3 Cum ar arăta codul — Arhitectura Propusă

Nu modificăm `ActiveGattProber.cs` existent (care rămâne non-invaziv). Adăugăm un modul nou, opt-in, sub un flag explicit (ex. `--whisper-poc`).

**Structura Fișierelor Noi (`ActiveDetection/`):**
1.  `FastPairCrypto.cs`: Wrapper peste `System.Security.Cryptography` pentru ECDH P-256, SHA-256 și AES-128-ECB.
2.  `FastPairModelCatalog.cs`: Interfață și implementare JSON pentru maparea Model ID → Cheie Publică Anti-Spoofing.
3.  `KeyBasedPairingProber.cs`: Logica de orchestrare a atacului (conectare, criptare, scriere, așteptare răspuns).

**Schițe de Semnături (C#):**

```csharp
// ActiveDetection/FastPairCrypto.cs
public static class FastPairCrypto
{
    // Generează pereche efemeră secp256r1
    public static (byte[] PrivateKey, byte[] PublicKey) GenerateEphemeralKeyPair();
    
    // ECDH(priv, providerPub) -> SHA-256(sharedSecret) -> primii 16 octeți = Cheie AES
    public static byte[] DeriveSessionKey(byte[] privateKey, byte[] providerPublicKey);
    
    // Criptare AES-128-ECB (fără padding, exact 16 octeți)
    public static byte[] EncryptBlock(byte[] key, byte[] plaintext);
}

// ActiveDetection/FastPairModelCatalog.cs
public sealed record FastPairModelInfo(string ModelId, byte[] AntiSpoofingPublicKey, string? ProductName);
public interface IFastPairModelCatalog
{
    bool TryGet(string modelIdHex, out FastPairModelInfo info);
}

// ActiveDetection/KeyBasedPairingProber.cs
public sealed record WhisperPairResult(
    bool IsVulnerable, 
    string? BrEdrAddressObserved, 
    string Evidence);

public static class KeyBasedPairingProber
{
    public static async Task<WhisperPairResult> ExecuteAttackAsync(
        BluetoothDeviceRecord record, 
        IFastPairModelCatalog catalog, 
        CancellationToken ct);
}
```

**Fluxul `ExecuteAttackAsync`:**
1.  Conectare BLE la `record.MacAddress` (folosind retry-ul existent).
2.  Citire Model ID din char `FE2C1233` (dacă nu e deja cunoscut).
3.  Lookup cheie publică în `catalog`. Dacă nu există → Abort ("Model necunoscut").
4.  Generare chei efemere și derivare cheie sesiune (`FastPairCrypto`).
5.  Construire payload 16 octeți: `[BLE Address (6)] [Nonce (8)] [Flags (2)]`.
6.  Criptare payload cu AES-128-ECB.
7.  Activare notificări pe char `FE2C1234`.
8.  Scriere payload criptat + cheia noastră publică pe `FE2C1234`.
9.  Așteptare notificare (timeout 5s).
10. Dacă vine răspuns → Parsează adresa BR/EDR → `IsVulnerable = true`.

### 4.4 Întrebarea ta despre Connectable

> *"Nuanță importantă din paper: atacul funcționează chiar dacă dispozitivul e conectat la telefon. Filtrul nostru actual `Advertisement.Connectable == true` este prea restrictiv?"*

**Răspuns:** Da, este prea restrictiv pentru un PoC real, dar WinRT are limitări.
*   **Teoretic:** Atacul funcționează în "steady state" (conectat la alt device).
*   **Practic (WinRT):** Dacă dispozitivul e conectat la laptop, WinRT îl ascunde din watcher sau blochează conexiuni concurente. Dacă e conectat la telefon, s-ar putea să nu mai fie "Connectable" în advertising, dar tot răspunde la connection request.
*   **Decizie:** Pentru PoC, vom relaxa filtrul în `KeyBasedPairingProber` să încerce conexiunea la orice dispozitiv cu UUID `0xFE2C`, indiferent de flag-ul `Connectable` din advertising, dar vom afișa un warning dacă dispozitivul pare ocupat.

### 4.5 Windows vs VM Linux — Fezabilitate

| Componentă | Windows / WinRT (.NET) | Linux (BlueZ / Python) | Verdict |
| :--- | :--- | :--- | :--- |
| **Crypto (P-256, AES)** | Nativ în .NET (`System.Security`) | Librării Python (`cryptography`) | **Windows OK** |
| **GATT Read/Write** | API stabil (`GattCharacteristic`) | `gatttool` / `bleak` | **Windows OK** |
| **Notificări GATT** | Suportat (`ValueChanged`) | Suportat | **Windows OK** |
| **Attach BR/EDR** | Dificil (API-uri limitate pentru pairing forțat) | Ușor (`bluetoothctl connect`) | **Linux mai bun** |
| **Sniffing HCI** | Imposibil fără driver special | Ușor (`hcidump`) | **Linux necesar doar pentru debug** |

**Recomandare:** Implementăm Pașii 1–6 pe **Windows** în C#. Este suficient pentru a demonstra vulnerabilitatea ("Providerul a răspuns la cererea de pairing neautorizată"). Pasul 7 (preluarea contului) este riscant și etic dubios, așa că îl lăsăm ca "work future" sau îl simulăm într-un VM Linux separat dacă comisia cere neapărat demonstrarea hijacking-ului complet.

### 4.6 Blocaje și întrebări pentru Qwen.ai

1.  **Cheile Anti-Spoofing:** Unde găsesc o listă validă de Model ID-uri Philips TAT3509 și cheile lor publice asociate? Există un repo GitHub sau trebuie să le extrag manual din APK-ul Android Fast Pair?
2.  **Structura Payload-ului:** Confirmi layout-ul exact al celor 16 octeți pentru `FE2C1234`? (Ordine little-endian pentru adresă? Cum generez nonce-ul corect?)
3.  **WinRT Write Permissions:** Caracteristica `FE2C1234` necesită `WriteWithoutResponse` sau `WriteWithResponse`? WinRT blochează scrierea dacă dispozitivul nu este împerecheat?
4.  **Parsing Răspuns:** Cum arată binar notificarea de răspuns? Trebuie să caut adresa BR/EDR într-un offset specific?
5.  **Philips Patched?** Am făcut un update de firmware recent. Cum pot verifica rapid dacă Model ID-ul meu mai este în lista vulnerabilă înainte de a scrie codul?
6.  **Gestionarea Erorilor:** Dacă scrierea eșuează cu `AccessDenied`, înseamnă că e imun sau că e deja conectat la alt device?
7.  **Etichetare în UI:** Cum distingem în output clar între "Sondă Non-Invazivă" (cea veche) și "Atac WhisperPair" (noua)?

### 4.7 Constrângeri Etice și Tehnice

*   **Ținte:** Exclusiv dispozitivele mele personale (Philips TAT3509, Sony WH-1000XM5 pentru teste negative).
*   **Non-Destructiv:** Fără jamming, fără flood, fără forțarea deconectării de la telefon.
*   **Opt-In:** Modulul de atac nu rulează niciodată default. Necesită flag explicit `--whisper-poc`.
*   **Scop Academic:** Demonstrarea faptului că *predicatul de pairing* nu este verificat corect de firmware, nu exploatarea maliciousă a conturilor Google.