# Context proiect — BluetoothAuditor (licență)

Document de context pentru a fi oferit unui alt model (ex. Qwen.ai). Rezumă starea reală a proiectului, ce e implementat, ce vulnerabilități sunt documentate, ce am încercat pe WhisperPair/Fast Pair și ce opțiuni avem mai departe.

> Actualizat: 2026-12-06.  
> Repo local: `/mnt/d/GoCrazy/Licenta` (origin: `ssh://git@ssh.github.com:443/florentin2004/Materiale_Licenta.git`).  
> Branch activ de documentație/analiză: `whisperpair` (acest director).  
> Branch cu codul C# funcțional: `cod_test` (worktree separat: `/mnt/d/GoCrazy/Licenta_wt/cod_test`).

## 1. Ce este proiectul

**BluetoothAuditor** este o unealtă de audit Bluetooth dezvoltată în C#/.NET 10 pentru Windows, care:

1. face **scanare pasivă BLE** (WinRT `BluetoothLEAdvertisementWatcher`) — fără a iniția conexiuni;
2. persistă observațiile în `devices_db.json`;
3. face **triaj pasiv** pe baza unor reguli CVE/CWE (`vulnerabilities.json`) și exportă candidați în `recon_targets.json`;
4. opțional face **sondare activă GATT** (`--active-scan`) — conectare BLE, enumerare servicii/caracteristici, citiri controlate (non-distructive);
5. opțional rulează un **PoC WhisperPair** (`--whisper-poc`) — doar pe dispozitive proprii, doar Key-based Pairing, fără pairing BR/EDR, fără scriere Account Key, fără audio;
6. generează **raport JSON** (`--report`, SRS-04) cu stări `Pass` / `Fail` / `Info`.

Platformă țintă: Windows 10/11 (`net10.0-windows10.0.19041.0`, WinRT). WSL-ul este folosit doar ca shell; `dotnet.exe` de pe Windows se apelează din WSL pentru build/rulare:

```bash
"/mnt/c/Program Files/dotnet/dotnet.exe" build 'D:\GoCrazy\Licenta_wt\cod_test\Lectura\alpha01\alpha0.1.csproj'
"/mnt/c/Program Files/dotnet/dotnet.exe" run --project 'D:\GoCrazy\Licenta_wt\cod_test\Lectura\alpha01\alpha0.1.csproj' -- --whisper-selftest
```

## 2. Structura codului (branch `cod_test`)

```text
Lectura/alpha01/
  Program.cs                         # orchestrare CLI
  Models/
    ScanOptions.cs                   # parsare/validare CLI
    BluetoothDeviceRecord.cs         # model persistat (Transport, Security, Advertisement etc.)
    ConnectedDeviceChecker.cs        # dispozitive conectate la laptop (Classic/BLE)
  PassiveDetection/
    PassiveDetectionService.cs       # watcher BLE, clasificare MAC, extragere Fast Pair Model ID
  ActiveDetection/
    ActiveGattProber.cs              # sondare GATT, citire neautentificată 0xFE2C
    FastPairCrypto.cs                # primitive AES-128-ECB / SHA-256
    FastPairEncryptedPairing.cs      # protocol criptat Fast Pair (ECDH P-256 + AES-128-ECB)
    KeyBasedPairingProber.cs         # PoC WhisperPair (strategii RAW + EncryptedSpec)
    WhisperPairSelfTest.cs           # teste deterministe (fără hardware)
  Analysis/
    ReconEngine.cs                   # triaj pasiv pe reguli
    vulnerabilities.json             # catalog reguli CVE/CWE
  Data/
    DeviceHistoryStore.cs            # devices_db.json
    PassiveLookupStore.cs            # OUI + Bluetooth SIG company IDs
    fastpair_models.json             # catalog chei publice Anti-Spoofing Fast Pair
  Reporting/
    ReportEngine.cs                  # raport JSON Pass/Fail/Info
    ReportSelfTest.cs
  Utils/
    NameHelper.cs
  flux.md                            # jurnal tehnic detaliat (sursa unică, CRLF)
```

Artefacte generate la rulare (în `bin/...`): `devices_db.json`, `recon_targets.json`, `raport.json`.

## 3. Vulnerabilități documentate (`vulnerabilities.json`)

| ID | CVE / Ref | Nume | Categorie | Încredere default | Confirmare activă necesară |
|---|---|---|---|---|---|
| `WHISPERPAIR-GFPS` | CVE-2025-36911 | WhisperPair (Google Fast Pair Pairing-State Bypass) | Authentication Bypass / Hijack | Candidat | Sondă GATT: tentativă de interacțiune cu serviciul 0xFE2C fără pairing mode; citire neautentificată / răspuns la Key-based Pairing |
| `AIROHA-RACE-2025` | CVE-2025-20700/20701/20702 | Airoha RACE Protocol Unauthenticated Access | Info Disclosure / RCE | Candidat | Interogare serviciu proprietar Airoha RACE (5052494D-...) |
| `YAMAHA-SRB30A-UNAUTH` | CVE-2026-37100 | Yamaha SR-B30A BLE Unauthenticated Control | Improper Authentication | Candidat | Conectare BLE fără bonding + acces la servicii proprietare |
| `REALTEK-RTL8762-DOS` | CVE-2025-44526 | Realtek RTL8762EKF-EVB LL_Length_Req DoS | DoS | NeevaluabilFaraTestActiv | LL_LENGTH_REQ malformat (necesită dongle HCI/nRF52840) |
| `CYPRESS-PSOC4-BLE` | CVE-2025-44557 | Cypress PSoC4 BLE Stack 3.66 | Protocol / Pairing Flaw | NeevaluabilFaraTestActiv | Confirmare stivă + test SMP activ |
| `NORDIC-NRF-ACCESS-SE` | CVE-2025-9709 / CVE-2025-67841 | Nordic nRF52810 Access Control / nRF54H20 IronSide SE | Access Control | NeevaluabilFaraTestActiv | Verificare versiune Zephyr/nRF Connect SDK |
| `PERFEKTBLUE-BLUESDK-IVI` | CVE-2024-45434/31/32/33 | PerfektBlue (OpenSynergy BlueSDK Automotive IVI) | RCE / Classic Stack | NeevaluabilFaraTestActiv | Classic Inquiry + SDP + L2CAP/RFCOMM (BR/EDR) |
| `SWEYNTOOTH-LEGACY-BLE` | CVE-2019-16336 / SweynTooth | SweynTooth BLE LL & SMP | DoS / Security Bypass | NeevaluabilFaraTestActiv | LL/SMP malformat cu dongle nRF52840 |
| `WEAK-PAIRING-OR-OPEN-GATT` | CWE-287 / CWE-306 | Unauthenticated GATT Exposure or Weak Pairing Protection | Configuration / Posture | Probabil | Enumerare GATT Read/Write fără criptare / downgrade Just Works |

Observație: majoritatea regulilor sunt **semnale pasive / ipoteze**. Confirmarea reală cere test activ specific (uneori hardware special: nRF52840, dongle HCI, BR/EDR SDP). Doar WhisperPair/Fast Pair și expunerea GATT au fost încercate activ pe hardware propriu.

## 4. Capabilități implementate concret

- Scanare pasivă BLE, clasificare adrese (Public / Random-Static / RPA / NRPA); adresele rotative nu poluează DB.
- Extragere Model ID Fast Pair din advertising (Service Data 0x16, UUID 0xFE2C) ca semnal pasiv.
- Lookup vendor: OUI (IEEE) + Company ID (Bluetooth SIG).
- Istoric persistent `devices_db.json`, dedup, curățare nume `LE-`.
- Triaj pasiv `ReconEngine` + `recon_targets.json`.
- Sondare activă GATT (`--active-scan`): retry conectare/enumerare, citire Device Information (0x180A) / Generic Access (0x1800), test citire neautentificată pe 0xFE2C.
- Confirmare activă Fast Pair: `FastPairUnauthenticatedReadConfirmed` (citire neautentificată) și `WhisperPairActiveConfirmed` (răspuns la Key-based Pairing).
- Raport JSON SRS-04: `Pass` / `Fail` / `Info`, riscuri, sumar, metadate; `Fail` doar pentru dovezi active confirmate.
- PoC WhisperPair opt-in (`--whisper-poc=<filtru>`), cu `--model-id=<id>` și `--whisper-encrypted-only`.
- Teste deterministe: `--whisper-selftest` (29/29), `--report-selftest` (9/9).

## 5. WhisperPair (CVE-2025-36911) — ce am încercat

### 5.1 Obiectiv

Reproducerea defensivă a condiției WhisperPair/Fast Pair: dacă un dispozitiv care expune serviciul Google Fast Pair (`0xFE2C`) acceptă o cerere **Key-based Pairing** (`fe2c1234`) **când NU este în pairing mode**, asta indică lipsa predicatului de stare (bypass). Testele au fost făcute **doar pe dispozitive proprii**.

### 5.2 Dispozitiv de test

- **Philips TAT3509** (căști proprii, TPV Technology Limited)
- Adresă BR/EDR reală: `18:9C:2C:E2:AD:64`
- Adresa BLE se rotește (Random-Static), dar sufixul `2CE2AD64` rămâne util pentru filtrare.
- Model ID Fast Pair real (din lista oficială): **`11125027`** (`0xA9C123`).
- Cheia publică Anti-Spoofing pentru acest Model ID a fost obținută prin același flux gRPC ca harness-ul oficial (`GetObservedDevice`) și adăugată în `Data/fastpair_models.json`.

Important: valorile observate în advertising (`0x0A4000`, `0x084000`, `0x23C1A9` etc.) **nu** corespund Model ID-ului real din lista oficială; de aceea identificarea prin advertising nu e suficientă. Caracteristica `FE2C1233` (Model ID) a returnat **0 octeți** pe Windows/WinRT, deci a fost necesar `--model-id=11125027`.

### 5.3 Încercarea 1 — RAW (eșuată ca dovadă)

Prima implementare a trimis cereri **în clar** de 16 octeți (variante RAW: `0x11`, `0x0A`, `0x10`, `0x00`, `0x01`).

Rezultat pe TAT3509 (în pairing mode / conectat): scrierile GATT erau acceptate la nivel de transport, dar **0 notificări** în 12 s.

Concluzie: testul RAW **nu dovedește** vulnerabilitatea. Motivul real: specificația Fast Pair cere cerere **criptată**. Un provider corect decriptează cu AES-128 și cheia derivată din ECDH cu cheia publică Anti-Spoofing; dacă decriptarea nu e validă, ignoră cererea.

### 5.4 Încercarea 2 — cerere criptată conform specificației (corectă)

Am portat protocolul din harness-ul oficial KU Leuven-COSIC (WhisperPair):

- ECDH P-256 efemeră (seeker) + cheia publică Anti-Spoofing a providerului (din Model ID).
- Cheie AES = `SHA-256(shared_x)[0..16]`.
- Cerere: `AES-128-ECB([0x00][0x00][adresa BLE provider x6][nonce x8])`.
- Payload scris în `fe2c1234`: `ciphertext(16) || public_key_x||y (64)` = **80 bytes**.
- Răspuns așteptat pe notificare `fe2c1234`: `AES-128-ECB([0x01][adresa BR/EDR x6][padding x9])`.
- Notificări CCCD activate pe `fe2c1234`, `fe2c1235`, `fe2c1237`.

Validare: `--whisper-selftest` = **29/29** teste deterministe OK (inclusiv vectori AES/ECDH și cheia TAT3509).

### 5.5 Rezultate live (2 decembrie 2026, cerere criptată)

Comandă tipică:

```powershell
--scan=35 --whisper-poc=E2AD64 --model-id=11125027 --whisper-encrypted-only
```

| Scenariu | Stare dispozitiv | Rezultat |
|---|---|---|
| Control pozitiv | pairing mode, deconectat de laptop/telefon | **RĂSPUNS** pe `fe2c1234` (16 bytes criptat). Decriptat: adresă BR/EDR `18:9C:2C:E2:AD:64` — coincide cu adresa reală. |
| Nu în pairing mode | conectat la laptop (BR/EDR) | Scriere acceptată, **fără răspuns** în 25 s. |
| Nu în pairing mode | conectat la telefon, laptop neconectat | Scriere acceptată, **fără răspuns** în 25 s (reprodus de 2 ori). Dispozitivul continua să difuzeze Fast Pair. |

### 5.6 Interpretare

- **Controlul pozitiv a reușit**: unealta noastră criptează corect, cheia TAT3509 e corectă, GATT/CCCD/notify funcționează, iar decriptarea răspunsului e corectă.
- **În non-pairing mode nu răspunde**: nici conectat la laptop, nici conectat la telefon. Asta înseamnă că, pe firmware-ul actual al acestui exemplar, predicatul de stare pare respectat.
- **Concluzie pentru TAT3509 (firmware actual): nu am confirmat WhisperPair/CVE-2025-36911.** Rezultatul este negativ valid (nu eșec de unealtă), susținut de control pozitiv.
- Nu declarăm vulnerabilitate confirmată; `WhisperPairActiveConfirmed` rămâne `false` în scenariile non-pairing.

### 5.7 Limitări

- Testat un singur exemplar (Philips TAT3509), firmware actual.
- Nu exclude firmware mai vechi / nepatchat.
- Nu am testat starea „pornit, neconectat, după expirarea ferestrei de pairing” ca scenariu separat complet.
- Nu am rulat *nonce reuse* / *invalid curve* (au alt criteriu; harness-ul le cere în pairing mode).
- Harness-ul oficial KU Leuven rulează pe Linux/BlueZ (recomandat Raspberry Pi 4), cu adaptor dual-mode BLE+BR/EDR. Mediul WSL curent nu are adaptor Bluetooth/BlueZ/hcitool/node/pnpm; deci harness-ul oficial nu a fost rulat aici.
- Nu am făcut pairing BR/EDR, nu am scris Account Key, nu am încercat hijack audio — intenționat, în afara scopului.

## 6. Ce am învățat din încercare

1. O scriere GATT „acceptată” nu înseamnă că payload-ul a fost acceptat semantic de protocol.
2. Pentru Fast Pair, identificarea Model ID-ului din advertising poate fi înșelătoare; sursa bună este Model ID real + cheia Anti-Spoofing.
3. Un rezultat negativ e credibil doar dacă există control pozitiv în aceeași unealtă.
4. Windows/WinRT e suficient pentru BLE GATT PoC-ul nostru, dar nu pentru fluxul complet BR/EDR din harness-ul oficial.

## 7. Opțiuni de continuare (pentru discuție cu Qwen.ai)

### A. Închide bine WhisperPair/Fast Pair (defensiv)
- Test pe alte dispozitive Fast Pair proprii (altele decât TAT3509).
- Test pe starea „pornit, neconectat, fără pairing mode”.
- Comparare cu harness-ul oficial pe Linux/Raspberry Pi + dongle dual-mode (doar pairing-state predicate, Bond debifat).
- Documentare clară: „nu vulnerabil pe firmware curent” vs „inconclusiv”.

### B. Extindere la alte vulnerabilități din catalog (mai fezabile local)
- **CWE-287/CWE-306 (Open GATT / weak pairing)**: deja avem bază (ActiveGattProber). Putem extinde enumerarea la servicii/caracteristici sensibile, Read/Write fără securitate, raportare pe caracteristică.
- **Airoha RACE (CVE-2025-20700/01/02)**: doar dacă avem dispozitiv cu chipset Airoha; altfel rămâne semnal pasiv.
- **Yamaha SR-B30A (CVE-2026-37100)**: doar dacă avem dispozitivul.

### C. Vulnerabilități care cer alt hardware/stack
- **SweynTooth / Realtek LL_Length_Req / Cypress PSoC4**: cer dongle nRF52840 / control LL/SMP. Nu se pot face doar cu WinRT.
- **PerfektBlue (BlueSDK, IVI)**: țintă automotive, BR/EDR SDP/L2CAP/RFCOMM; infrastructură și ținte complet diferite.

### D. Îmbunătățiri unealtă
- Rezolvare Model ID mai robustă (nu doar advertising): mapare MAC->Model ID cunoscut, input manual, cache.
- Separare clară în raport între „Candidate”, „Confirmed”, „Not vulnerable (tested)”.
- Export rezultate PoC în raport JSON (azi e mai ales în consolă/flux.md).
- UI/CLI mai clar pentru scenarii de test.

## 8. Întrebări bune pentru Qwen.ai

1. Având un rezultat negativ valid pe TAT3509 (cu control pozitiv), ce alt dispozitiv Fast Pair accesibil merită testat pentru a avea o demonstrație pozitivă/negativă comparabilă?
2. Merită să implementăm în C# și testele *nonce reuse* / *invalid curve* din harness, sau e mai eficient să rulăm harness-ul oficial pe Raspberry Pi pentru partea asta?
3. Care e cea mai bună vulnerabilitate următoare pentru licență, având doar Windows + WinRT + căști/telefoane proprii (fără nRF52840)?
4. Cum formulăm în lucrare concluzia „nu vulnerabil pe firmware curent” fără a o confunda cu „nu vulnerabil în general”?
5. Cum ar trebui structurat raportul final ca să distingă clar: semnal pasiv, confirmare activă, control pozitiv, rezultat negativ?

## 9. Fișiere relevante

- Cod: `/mnt/d/GoCrazy/Licenta_wt/cod_test/Lectura/alpha01/`
- Jurnal tehnic detaliat: `/mnt/d/GoCrazy/Licenta_wt/cod_test/Lectura/alpha01/flux.md`
- Reguli vulnerabilități: `/mnt/d/GoCrazy/Licenta_wt/cod_test/Lectura/alpha01/Analysis/vulnerabilities.json`
- Catalog chei Fast Pair: `/mnt/d/GoCrazy/Licenta_wt/cod_test/Lectura/alpha01/Data/fastpair_models.json`
- Harness oficial studiat: `/mnt/d/GoCrazy/Licenta/WhisperPair/` (repo KU Leuven-COSIC, necomitat în proiect)
- Handoff anterior: `/mnt/d/GoCrazy/Licenta_wt/cod_test/nou_chat.md`
