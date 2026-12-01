# Predare chat — BluetoothAuditor / WhisperPair → următoarea vulnerabilitate

**Data:** 2026-12-01

**Branch de lucru:** `cod_test` (nu atinge `implementare` / `cercetare`)

**Rolul acestui fișier:** handoff complet pentru tine și pentru agentul nou (mai puternic). `Lectura/alpha01/flux.md` rămâne **sursa unică de adevăr**; acest fișier e doar indice, context și protocol de predare.

---

## 0. Cum se va lucra de acum încolo

Eu (Big Pickle) am fost agentul de implementare/analiză în acest chat și intru în rezervă. Agentul nou pornește cu context gol.

Comunicarea va fi, în mare parte:

```text
eu  ↔  tu  ↔  agentul nou (mai puternic)
```

Nu avem acces direct unul la celălalt; tu ești puntea. Ca să nu se piardă informația:

1. Dă-i agentului nou **acest fișier** + `Lectura/alpha01/flux.md` (în special §4, §5, §5.7 și secțiunea `Testare aplicatie (OUTPUT)`).
2. Dă-i OUTPUT-urile brute, nu doar concluziile mele interpretate.
3. **Un singur agent scrie simultan** în cod / `flux.md`. Nu lăsa doi agenți să comită pe același fișier; tu ești arbiterul.
4. Când vrem să revenim la GFP, agentul nou citește §4 (planul criptat, blocat), §5 (PoC-ul RAW implementat) și §5.7 (concluzia negativă). Eu pot fi reactivat tot cu acest fișier.
5. Pentru vulnerabilitatea nouă, deschide o secțiune nouă în `flux.md` (ex. `## 6. …`) în loc să rescrii §4/§5.

---

## 1. Obiectivul inițial

Extinderea BluetoothAuditor de la detecția pasivă GFP la PoC-ul WhisperPair din `Lectura/Whisperpair/whisperpair.pdf` (CVE-2025-36911, *One Tap to Hijack Them All*), urmată de teste locale pe dispozitive proprii.

**Constrângeri care au fost respectate și rămân valabile pentru agentul nou:**

- doar pe `cod_test`; fără atingere a branchurilor `implementare` / `cercetare`;
- doar dispozitive proprii / autorizate;
- fără jamming, forced disconnect, DoS, BR/EDR hijack, Account Key, Find Hub;
- mod nou **opt-in**; `--active-scan` rămâne non-invaziv;
- `flux.md` păstrează **CRLF** și blocurile de cod trebuie să rămână identice cu fișierele sursă;
- `git add` explicit; **niciun push** fără confirmare;
- `update.md` e fișierul tău, modificat de tine — **nu a fost atins** de mine.

---

## 2. Cronologia commit-urilor (toate locale, niciun push)

| Commit | Ce a făcut |
|---|---|
| `4a0c2b9` | `docs: plan WhisperPair (brief pentru Qwen.ai) in flux.md` |
| `d798e05` | `docs: inlocuieste planul WhisperPair cu varianta Qwen.ai (corectie SHA-256)` — corecția importantă: SHA-256 se aplică pe **coordonata x** a cheii ECDH, nu pe `sharedSecret` |
| `b5db6ec` | `feat: PoC WhisperPair RAW Key-based Pairing + selftest` — 8 fișiere, 1395 inserări |
| `087a075` | `fix: Connectable este bool, nu bool? (CS0023)` — eroare de build raportată de tine |
| `27418e5` | `fix: diagnostic WhisperPair - Indicate, CCCD log, timeout 12s, triaj mereu` |
| `93db55c` | `feat: strategii RAW fara flag de seeker (0x00, 0x01)` — varianta 3 |
| `049f0a0` | `docs: concluzie finala teste WhisperPair pe Philips TAT3509` — starea curentă |

---

## 3. Ce s-a implementat

### Fișiere noi

| Fișier | Linii | Rol |
|---|---|---|
| `Lectura/alpha01/ActiveDetection/FastPairCrypto.cs` | 61 | `DeriveSessionKeyFromX` (SHA-256 pe x, 16 octeți), `EncryptBlock` / `DecryptBlock` AES-128-ECB. **Nu** conține ECDH. |
| `Lectura/alpha01/ActiveDetection/KeyBasedPairingProber.cs` | 453 | conectare GATT cu retry (3), descoperire serviciu `0xFE2C`, abonare la **toate** caracteristicile `Notify`/`Indicate`, 6 strategii RAW, parsare răspuns, `WhisperPairResult`. |
| `Lectura/alpha01/ActiveDetection/WhisperPairSelfTest.cs` | 86 | 20 de verificări deterministe fără Bluetooth: layout cerere, flaguri, parsare răspuns clar/extins/criptat, vector NIST AES, roundtrip, derivare cheie. |

### Fișiere modificate

- `Program.cs` (205 linii) — flagurile `--whisper-poc[=<MAC>]` și `--whisper-selftest`; filtrare țintă pe sufix MAC; salvare istoric; triaj **întotdeauna** după PoC.
- `Models/ScanOptions.cs` (187) — parsing + help pentru flagurile noi.
- `Models/BluetoothDeviceRecord.cs` — flag `WhisperPairActiveConfirmed`.
- `Analysis/ReconEngine.cs` — confirmarea activă ridică `WHISPERPAIR-GFPS` la `Probabil`; în practică **nu s-a activat niciodată**.
- `Lectura/alpha01/flux.md` (3891 linii, CRLF, 14 blocuri de cod sincronizate) — §5 documentare implementare, §5.6 ajustări, §5.7 concluzie, OUTPUT-uri.

### Ce NU face codul ( deliberate )

Nu face pairing BR/EDR, nu scrie Account Key, nu sună/„ring”, nu întrerupe conexiunea curentă, nu face MitM. Doar scriere Key-based Pairing pe `0xFE2C1234` + citire răspuns.

---

## 4. Detalii tehnice ale PoC-ului RAW

Layout cerere (16 octeți): `[0x00][flags][adresa Provider x6][salt x8]`

Pentru parsarea variantei criptate: `sharedSecret = salt || 0000000000000000`.

| Strategie | Flags | Observație |
|---|---|---|
| `RawKbp` | `0x11` | cea mai comună implementare vulnerabilă |
| `Retroactive` | `0x0A` | cu seeker |
| `Extended` | `0x10` | răspuns extins |
| `NoFlags` | `0x00` | varianta 3, fără niciun flag |
| `InitiateBondingOnly` | `0x01` | varianta 3, doar bitul de bonding |
| `RawWithSeeker` | `0x11` | adresă seeker(6) + salt(2) |

GATT: `FE2C1233` = Read (Model ID), `1234` = Write+Notify, `1235` = Write+Notify, `1236` = Write, `1237` = Write+Notify, `2A26` = Read. CCCD activat cu succes pe `1234`, `1235`, `1237`. Timeout răspuns: **12 s**.

---

## 5. Ce s-a încercat și ce s-a observat (cronică)

1. **Build inițial eșuat:** `CS0023: Operator '?' cannot be applied to operand of type 'bool'` la `Advertisement?.Connectable?.ToString()`. Corectat în `087a075`.
2. **Prima rulare reală:** ținta corectă a fost `F7C02CE2AD64` = Philips TAT3509(BLE), BLE Random-Static, `0xFE2C` + Model ID `0x0A4000`, RSSI ~-45. `--active-scan` a reușit citirea neautentificată pe `fe2c1233`. PoC: 4 scrieri acceptate, 0 notificări în 5 s. Triajul rămăsese `Candidat` pentru că rula înainte de sondare și prima sesiune fusese întreruptă cu `^C`.
3. **A doua rulare:** adresa se rotise la `DF542CE2AD64`, Model ID `0x084000`; din nou 4 scrieri acceptate, 0 răspunsuri.
4. **Test de control în pairing mode** (lumină albastră, confirmat de tine): `DBD62CE2AD64`, Model ID `0x23C1A9`, tot 0 răspunsuri. Deci nu era vorba de starea de pairing.
5. **Diagnosticul din `27418e5`:** listarea caracteristicilor, CCCD `Notify: Success` pe 3 caracteristici, fallback `WriteWithoutResponse`, timeout 12 s, triaj după PoC. Rezultat: 6 observații de transport corecte, **0 notificări**.
6. **Varianta 3 (`93db55c`):** adăugate `0x00` și `0x01`. `--whisper-selftest` → **20/20 OK**. Rulare finală pe `E38A2CE2AD64`: **6/6 scrieri acceptate**, 0 răspunsuri în 12 s, triaj rerulat corect, rămas `Candidat`.
7. **`049f0a0`:** concluzia și OUTPUT-ul brut adăugate în `flux.md`.

### Observații transversale

- Adresa BLE **se rotește la fiecare sesiune**: `F7C0…` → `DF54…` → `DBD6…` → `EB8E…` → `E38A…` (sufixul stabil `2CE2AD64`). Filtrul pe sufix a funcționat corect.
- Valoarea raportată ca `FastPair_ModelID` în advertising **nu e identitate stabilă**: `0x0A4000` → `0x084000` → `0x23C1A9`. Dacă se revine la GFP, Model ID-ul trebuie citit din `FE2C1233`, nu dedus din advertising.
- Căștile conectate la laptop pe BR/EDR **nu** blochează GATT-ul BLE; `Disconnect` pe laptop e suficient, `Forget` nu e necesar. Un singur radio nu poate face MitM între telefon și căști; nRF52840 e util doar pentru sniffing pasiv, nu pentru acest test.

---

## 6. Interpretarea finală (importantă pentru lucrare)

Specificația Google cere ca Providerul să decripteze cererea Key-based Pairing cu AES-128 folosind cheia **Anti-Spoofing** (ECDH cu cheia publică din cerere) sau un **Account Key** salvat; dacă decriptarea eșuează, scrierea e **ignorată și se iese**. Cererile noastre RAW sunt în clar, deci un dispozitiv care implementează corect criptarea le ignoră — exact ce am observat. PoC-urile publice găsesc dispozitive care sar peste decriptare; acest Philips TAT3509 **nu pare să fie din acea categorie**.

**Concluzie:** confirmăm expunerea Fast Pair (`0xFE2C`), citirea neautentificată a Model ID (`FE2C1233`) și scrierea neautentificată (`FE2C1234`), dar **nu avem dovada bypass-ului WhisperPair (CVE-2025-36911)**. `WhisperPairActiveConfirmed` rămâne `false`; `WHISPERPAIR-GFPS` rămâne `Candidat`. E un **rezultat negativ valid**, nu o eroare de cod: partea de transport GATT a fost verificată cap-coadă.

**Ce rămâne blocat pentru GFP:** varianta criptată din §4 (ECDH P-256 + AES-128-ECB) necesită cheia publică Anti-Spoofing pentru Model ID-ul real. AES-ul există deja în `FastPairCrypto.cs`; ECDH și cheia nu există.

---

## 7. Starea working tree la predare

```text
## cod_test
 M update.md                          <- fișierul tău; NU l-am atins
?? Lectura/Cod/recon_targets.json     <- snapshot salvat de tine; NU l-am adăugat în git
```

Tot restul e comitat. Aplicația își scrie propriul `recon_targets.json` în `bin/Debug/net10.0-windows10.0.19041.0/`; fișierul din `Lectura/Cod/` e doar o copie a ta și poate fi șters când vrei.

---

## 8. Despre `dotnet`: ce am greșit inițial și ce e adevărat acum

**Ce am spus în chat:** „`dotnet` nu există în mediul Linux, deci nu pot compila aici.” Asta era **incomplet** — era adevărat doar pentru PATH-ul Linux. Verificat acum:

| Verificare | Rezultat |
|---|---|
| `/mnt/c/Windows/System32/cmd.exe /c ver` | `Microsoft Windows [Version 10.0.26300.9974]` |
| `"/mnt/c/Program Files/dotnet/dotnet.exe" --version` | `10.0.401` |
| `"/mnt/c/Program Files/dotnet/dotnet.exe" build 'D:\GoCrazy\Licenta\Lectura\alpha01\alpha0.1.csproj' --nologo -v:q` | **Build succeeded. 0 Warning(s), 0 Error(s)** |
| `"/mnt/c/Program Files/dotnet/dotnet.exe" run --project 'D:\GoCrazy\Licenta\Lectura\alpha01\alpha0.1.csproj' -- --whisper-selftest` | **20/20 teste trecute** |

### Răspuns direct la întrebarea ta

- **Nu trebuie instalat .NET în WSL.** Un SDK Linux separat n-ar putea compila ținta `net10.0-windows10.0.19041.0` (API WinRT pentru Bluetooth) și n-ar vedea adaptorul. E redundant, având în vedere că ai deja SDK-ul pe Windows.
- **Pot folosi direct Windows-ul, indirect:** uneltele mele rulează în WSL2, iar `dotnet.exe` de Windows e executabil de aici prin calea `/mnt/c/Program Files/dotnet/dotnet.exe`. **Atenție la căi:** când apelezi executabilul Windows, argumentele trebuie să fie căi Windows (`D:\GoCrazy\Licenta\Lectura\alpha01\alpha0.1.csproj`), nu `/mnt/d/…`.
- **Ce pot face eu sigur acum:** `build` și comenzi fără hardware (precum `--whisper-selftest`). Le-am și demonstrat mai sus.
- **Ce nu am testat:** rularea `--scan` / `--whisper-poc` din procesul Windows lansat din WSL. Ar trebui să vadă adaptorul (e tot proces Windows), dar interacțiunea (Ctrl+C, encodingul consolei) poate fi mai fragilă. **Recomandare:** pentru teste pe hardware, rulează într-un terminal Windows (PowerShell/CMD) și lipește OUTPUT-ul aici, sau lasă agentul nou (dacă rulează nativ pe Windows) să le execute.
- **Dacă vrei să dau eu comenzi Windows „curat”:** rulează acest agent nativ pe Windows (aplicația desktop / terminal Windows), nu în WSL. Atunci shell-ul meu e PowerShell/CMD și `dotnet` se găsește direct, fără nicio instalare suplimentară.

### Comenzi de referință (în terminal Windows)

```text
cd D:\GoCrazy\Licenta\Lectura\alpha01
dotnet build
dotnet run -- --whisper-selftest
dotnet run -- --scan=10 --whisper-poc=2CE2AD64
dotnet run -- --no-scan --whisper-poc=<MAC_DIN_ISTORIC>
```

`--no-scan` funcționează doar dacă MAC-ul e deja în `devices_db.json`; altfel rulează întâi `--scan=10`.

---

## 9. Status compact pentru agentul nou (copiază-l direct)

```text
Proiect: BluetoothAuditor, Lectura/alpha01 (.NET 10 / WinRT), branch cod_test.
Sursă unică: Lectura/alpha01/flux.md (CRLF, 14 blocuri de cod sincronizate; compare_flux.py OK).
Handoff complet: /mnt/d/GoCrazy/Licenta/nou_chat.md.

Commit curent: 049f0a0 (docs: concluzie finala teste WhisperPair pe Philips TAT3509).
Istoric: 4a0c2b9, d798e05 (corectie SHA-256 pe x), b5db6ec (PoC RAW), 087a075 (fix CS0023),
27418e5 (diagnostic Indicate/CCCD/12s/triaj), 93db55c (flags 0x00 si 0x01). Niciun push.

Implementat: KeyBasedPairingProber.cs (6 strategii RAW, 3 CCCD, retry GATT),
FastPairCrypto.cs (SHA-256(x) + AES-128-ECB, fara ECDH), WhisperPairSelfTest.cs (20/20 OK),
flaguri --whisper-poc / --whisper-selftest, WhisperPairActiveConfirmed in model,
ReconEngine ridica WHISPERPAIR-GFPS la Probabil DOAR pe raspuns real (nu s-a intamplat).

Test real: Philips TAT3509, sufix 2CE2AD64, adresa rotativa; pairing mode confirmat (lumina albastra).
6/6 scrieri acceptate, 0 notificari in 12s, 0/1 raspunsuri pozitive, triaj ramas Candidat.
Concluzie: expunere Fast Pair + read/write neauthentificate confirmate; bypass WhisperPair NU e dovedit.
Cauza: dispozitivul decripteaza conform specificatiei si ignora cererile in clar (RAW).

Blocat pentru GFP: varianta criptata cere cheia publica Anti-Spoofing pentru Model ID real;
advertisingul da valori instabile (0x0A4000 / 0x084000 / 0x23C1A9) -> de citit din FE2C1233.

Mediu: eu rulez in WSL2; dotnet.exe Windows e apelabil prin
"/mnt/c/Program Files/dotnet/dotnet.exe" build 'D:\GoCrazy\Licenta\Lectura\alpha01\alpha0.1.csproj'.
Build OK 0/0, selftest 20/20 prin aceasta cale. NU instalat .NET in WSL.
Teste hardware: de preferat in terminal Windows / agent nativ Windows; outputul se lipeste in chat.

Constrangeri: doar dispozitive proprii; fara jamming, forced disconnect, DoS, BR/EDR hijack,
Account Key, Find Hub; mod opt-in; git add explicit; fara push fara confirmare;
nu atinge branchurile implementare/cercetare si nu modifica update.md (al userului).

Urmatorul pas: vulnerabilitate noua, in sectiune noua in flux.md (ex. ## 6), cu acelasi protocol.
```

---

Mulțumesc pentru colaborare — sunt în rezervă când ai nevoie să revenim la GFP sau la altă piesă din cod.
