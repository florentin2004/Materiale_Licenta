# Răspuns: Da, planul lui OpenCode este excelent

Am analizat cu atenție propunerile lui OpenCode și **toate cele 5 decizii sunt corecte și bine justificate**. Iată evaluarea mea punctuală:

## ✅ Validarea deciziilor OpenCode

| # | Propunere OpenCode | Evaluare | Comentariu |
|---|---|---|---|
| 1 | **WhisperPair → Probabil pe baza dovezii ACTIVE, nu pe Model ID** | **Excelentă** | Este cea mai robustă abordare academică. Nu pretinzi vulnerabilitate pe un semnal pasiv nesigur (Model ID instabil), ci o confirmi după test activ. Asta aliniază codul cu metodologia de licență: "Candidat" pasiv → "Probabil" doar cu dovadă activă. |
| 2 | **Retry pe `GetGattServicesAsync`** | **Corectă** | Rezolvă problema reală observată la `Hue Play` (-91 dBm). |
| 3 | **Al doilea triaj după activ, condiționat** | **Corectă** | Condiționarea `opts.Connect && opts.ActiveScan` evită poluarea output-ului. |
| 4 | **Validare argumente fără `Environment.Exit`** | **Corectă** | `Parse` nu trebuie să aibă efecte laterale de terminare. `Main` gestionează afișarea help-ului și codul de ieșire. |
| 5 | **`CleanDeviceName` centralizat + aplicat la ingestie** | **Corectă** | Rezolvă problema numelor vechi cu "LE-" care rămân în istoric. |

**Poți să-l lași pe OpenCode să implementeze.** Totuși, pentru că mi-ai cerut și codul, ți-l generez mai jos integral, cu toate ajustările pe care le-ai specificat.

---

# Cod integral pentru toate cele 5 modificări

## 📄 FIȘIERUL 1 (NOU): `Utils/NameHelper.cs`

Creează folderul `Utils/` (dacă nu există) și adaugă acest fișier. Este helper-ul centralizat pentru curățarea numelor.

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

---

## 📄 FIȘIERUL 2 (MODIFICAT): `Models/ScanOptions.cs`

Înlocuiește complet fișierul. Acum `Parse` returnează un `ParseResult` cu erori, fără `Environment.Exit`.

```csharp
using System;
using System.Collections.Generic;
using System.Linq;

namespace BluetoothAuditor.Models;

/// <summary>
/// Rezultatul parsării argumentelor CLI. Conține opțiunile parse și lista de erori.
/// Dacă HasErrors e true, Main trebuie să afișeze help-ul și să returneze cod de ieșire 1.
/// </summary>
public class ParseResult
{
    public ScanOptions Options { get; init; } = new();
    public List<string> Errors { get; } = new();
    public bool HasErrors => Errors.Count > 0;
}

public class ScanOptions
{
    public int ScanSeconds { get; set; } = 8;
    public bool NoScan { get; set; }
    public string? TargetFilter { get; set; }
    public string? ConnectFilter { get; set; }
    public bool Connect { get; set; }
    public bool ActiveScan { get; set; }
    public bool Debug { get; set; }
    public bool ShowHelp { get; set; }

    // Opțiuni rezervate (parsate, dar nefolosite momentan)
    public bool Fast { get; set; }
    public bool NoPrompt { get; set; }
    public int? TimeoutSeconds { get; set; }
    public int? EnumTimeoutSeconds { get; set; }

    public string BaseDirectory { get; set; } = AppContext.BaseDirectory;

    /// <summary>
    /// Parsează argumentele CLI și returnează un ParseResult cu opțiuni și erori.
    /// Nu apelează Environment.Exit - caller-ul (Main) decide ce face cu erorile.
    /// </summary>
    public static ParseResult Parse(string[] args)
    {
        var result = new ParseResult();
        var opts = result.Options;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (arg == "--help" || arg == "-h")
            {
                opts.ShowHelp = true;
                return result;
            }
            else if (arg.StartsWith("--scan="))
            {
                string value = arg["--scan=".Length..];
                if (int.TryParse(value, out int seconds) && seconds > 0)
                {
                    opts.ScanSeconds = seconds;
                }
                else
                {
                    result.Errors.Add($"Valoare invalidă pentru --scan: '{value}'. Se așteaptă un număr întreg pozitiv.");
                }
            }
            else if (arg == "--scan")
            {
                // --scan fără valoare: eroare explicită, nu se ignoră silent
                result.Errors.Add("Opțiunea --scan necesită o valoare (ex: --scan=10).");
            }
            else if (arg == "--no-scan")
            {
                opts.NoScan = true;
                opts.ScanSeconds = 0;
            }
            else if (arg.StartsWith("--target="))
            {
                opts.TargetFilter = arg["--target=".Length..];
            }
            else if (arg == "--connect")
            {
                opts.Connect = true;
            }
            else if (arg.StartsWith("--connect="))
            {
                opts.Connect = true;
                opts.ConnectFilter = arg["--connect=".Length..];
            }
            else if (arg == "--active-scan")
            {
                opts.ActiveScan = true;
            }
            else if (arg == "--debug")
            {
                opts.Debug = true;
            }
            // Opțiuni rezervate (parsate, dar nefolosite)
            else if (arg == "--fast")
            {
                opts.Fast = true;
            }
            else if (arg == "--no-prompt")
            {
                opts.NoPrompt = true;
            }
            else if (arg.StartsWith("--timeout="))
            {
                if (int.TryParse(arg["--timeout=".Length..], out int t) && t > 0)
                    opts.TimeoutSeconds = t;
                else
                    result.Errors.Add($"Valoare invalidă pentru --timeout: '{arg["--timeout=".Length..]}'.");
            }
            else if (arg.StartsWith("--enum-timeout="))
            {
                if (int.TryParse(arg["--enum-timeout=".Length..], out int t) && t > 0)
                    opts.EnumTimeoutSeconds = t;
                else
                    result.Errors.Add($"Valoare invalidă pentru --enum-timeout: '{arg["--enum-timeout=".Length..]}'.");
            }
            else if (arg.StartsWith("--"))
            {
                result.Errors.Add($"Opțiune necunoscută: '{arg}'. Folosește --help pentru instrucțiuni.");
            }
        }

        return result;
    }

    public bool MatchesFilter(string macAddress, string name)
    {
        // --target are prioritate peste --connect=
        string? filter = TargetFilter ?? ConnectFilter;
        if (string.IsNullOrEmpty(filter))
            return true;

        return macAddress.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
               name.Contains(filter, StringComparison.OrdinalIgnoreCase);
    }

    public static void PrintHelp()
    {
        Console.WriteLine("Utilizare:");
        Console.WriteLine("  dotnet run -- [optiuni]");
        Console.WriteLine();
        Console.WriteLine("Opțiuni disponibile:");
        Console.WriteLine("  --help, -h                Afișează acest mesaj de ajutor și iese.");
        Console.WriteLine("  --scan=<secunde>          Durata scanării pasive BLE (implicit: 8 secunde).");
        Console.WriteLine("  --no-scan                 Sare peste scanarea BLE (analizează doar istoricul).");
        Console.WriteLine("  --target=<MAC|Nume>       Filtrează și analizează doar o țintă anume.");
        Console.WriteLine("  --connect[=<filtru>]      Rulează triajul pasiv (ReconEngine).");
        Console.WriteLine("  --active-scan             Rulează sondarea activă GATT pe țintele conectabile.");
        Console.WriteLine("  --debug                   Afișează detalii suplimentare.");
        Console.WriteLine();
        Console.WriteLine("Opțiuni rezervate (parsate, dar încă nefolosite):");
        Console.WriteLine("  --fast, --no-prompt, --timeout=<sec>, --enum-timeout=<sec>");
        Console.WriteLine();
        Console.WriteLine("Exemple:");
        Console.WriteLine("  dotnet run -- --help");
        Console.WriteLine("  dotnet run -- --scan=10 --debug");
        Console.WriteLine("  dotnet run -- --no-scan --connect=2CE2AD64");
        Console.WriteLine("  dotnet run -- --scan=6 --connect=2CE2AD64 --active-scan");
    }
}
```

---

## 📄 FIȘIERUL 3 (MODIFICAT): `Models/ConnectedDeviceChecker.cs`

Înlocuiește complet. Acum folosește `NameHelper.CleanDeviceName`.

```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Windows.Devices.Bluetooth;
using Windows.Devices.Enumeration;
using BluetoothAuditor.Utils;

namespace BluetoothAuditor.Models;

public record ConnectedDeviceInfo(string Name, string Id, string Transport);

public static class ConnectedDeviceChecker
{
    private static readonly Regex MacRegex = new(
        @"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
        RegexOptions.Compiled);

    private static readonly string[] RequestedProps = new[]
    {
        "System.Devices.Aep.ProtocolId",
        "System.Devices.Aep.IsConnected"
    };

    public static async Task CheckAndPrintConnectedAsync()
    {
        var connected = new List<ConnectedDeviceInfo>();

        try
        {
            // BR/EDR (Classic)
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

            // BLE
            var bleSelector = BluetoothLEDevice.GetDeviceSelectorFromPairingState(true);
            var bleDevices = await DeviceInformation.FindAllAsync(bleSelector, RequestedProps);

            foreach (var dev in bleDevices)
            {
                if (!IsConnected(dev)) continue;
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
            return;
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
                string transportTag = item.Transport == "Classic" ? "BR/EDR" : "BLE";
                Console.WriteLine($" - [{transportTag}] {item.Name} ({item.Id})");
            }
        }
    }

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

---

## 📄 FIȘIERUL 4 (MODIFICAT): `Data/DeviceHistoryStore.cs`

**Doar modificările** (nu am tot fișierul, deci îți dau doar blocurile de modificat).

### 4.1. Adaugă `using` la începutul fișierului:

```csharp
using BluetoothAuditor.Utils;
```

### 4.2. În metoda `ApplyPassiveObservations`, unde se creează/actualizează record-ul, găsește linia care setează `record.Name` și înlocuiește cu:

```csharp
// Curățare centralizată a prefixului "LE-" la ingestie
record.Name = NameHelper.CleanDeviceName(observation.LocalName ?? record.Name);
```

### 4.3. În metoda `LoadAsync` (sau echivalentul care încarcă `devices_db.json`), după deserializare, adaugă o buclă de migrare:

```csharp
// Migrare: curăță numele vechi cu prefix "LE-" din istoric
foreach (var record in AllRecords)
{
    if (!string.IsNullOrWhiteSpace(record.Name))
    {
        string cleaned = NameHelper.CleanDeviceName(record.Name);
        if (cleaned != record.Name)
        {
            record.Name = cleaned;
            _migrationApplied = true;
        }
    }
}

// Dacă s-a aplicat migrarea, salvăm automat la următorul SaveAsync
```

Adaugă un câmp privat în clasă:
```csharp
private bool _migrationApplied = false;
```

Și în `SaveAsync`, înainte de scriere:
```csharp
// Nu este necesar să modifici SaveAsync - migrarea se reflectă automat 
// la următoarea salvare (care oricum are loc la finalul ExecuteAsync)
```

---

## 📄 FIȘIERUL 5 (MODIFICAT): `ActiveDetection/ActiveGattProber.cs`

Înlocuiește complet. Are retry pe `GetGattServicesAsync` și setează flag-ul `FastPairUnauthenticatedReadConfirmed`.

```csharp
using System;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Text;
using System.Threading.Tasks;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using BluetoothAuditor.Models;

namespace BluetoothAuditor.ActiveDetection;

public static class ActiveGattProber
{
    /// <summary>
    /// Sondează un dispozitiv BLE: enumeră serviciile GATT, citește Generic Access (0x1800)
    /// și Device Information Service (0x180A), și execută sonda WhisperPair pe serviciul Fast Pair (0xFE2C).
    /// Include retry logic atât pentru conectare cât și pentru enumerarea serviciilor.
    /// </summary>
    public static async Task ProbeAsync(BluetoothDeviceRecord record, int timeoutSeconds = 15, int maxRetries = 3)
    {
        record.Security ??= new PassiveSecurityInfo();
        record.Hardware ??= new PassiveHardwareInfo();
        record.Security.ExposedServices ??= new();
        record.Security.AuditNotes ??= new();

        if (!ulong.TryParse(record.MacAddress, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong btAddress))
        {
            record.Security.GattAccess = "InvalidMac";
            Console.WriteLine("  -> Acces GATT esuat: InvalidMac");
            return;
        }

        var addressType = string.Equals(record.Advertisement?.AddressKind, "Public", StringComparison.OrdinalIgnoreCase)
            ? BluetoothAddressType.Public
            : BluetoothAddressType.Random;

        Console.WriteLine($"  -> Tentativa conectare la {record.MacAddress} ({record.Name})...");
        Console.WriteLine($"  -> Tip adresă: {record.Advertisement?.AddressKind ?? "necunoscut"}, Timeout: {timeoutSeconds}s, Retry: {maxRetries}");

        // ============================================================
        // RETRY PENTRU CONECTARE
        // ============================================================
        BluetoothLEDevice? bleDevice = null;

        for (int attempt = 1; attempt <= maxRetries; attempt++)
        {
            try
            {
                Console.WriteLine($"  -> Încercarea conectare {attempt}/{maxRetries}...");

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
                Console.WriteLine($"  -> Eroare la încercarea conectare {attempt}: {ex.Message}");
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
            // RETRY PENTRU ENUMERARE SERVICII
            // ============================================================
            GattDeviceServicesResult? servicesResult = null;

            for (int serviceAttempt = 1; serviceAttempt <= maxRetries; serviceAttempt++)
            {
                try
                {
                    Console.WriteLine($"  -> Încercare enumerare servicii {serviceAttempt}/{maxRetries}...");
                    servicesResult = await bleDevice.GetGattServicesAsync(BluetoothCacheMode.Uncached);

                    if (servicesResult.Status == GattCommunicationStatus.Success)
                    {
                        Console.WriteLine($"  -> Enumerare servicii reușită la încercarea {serviceAttempt}.");
                        break;
                    }
                    else
                    {
                        Console.WriteLine($"  -> Enumerare servicii eșuată: {servicesResult.Status}");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  -> Excepție la enumerare: {ex.Message}");
                }

                if (serviceAttempt < maxRetries)
                {
                    await Task.Delay(2000);
                }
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

                    if (service.Uuid == GattServiceUuids.GenericAccess)
                    {
                        await ReadGenericAccessNameAsync(service, record);
                    }
                    else if (service.Uuid == GattServiceUuids.DeviceInformation)
                    {
                        await ReadDeviceInformationAsync(service, record.Hardware);
                    }
                    else if (uuidStr.Contains("fe2c", StringComparison.OrdinalIgnoreCase))
                    {
                        await ProbeFastPairUnauthenticatedReadAsync(service, record);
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
        gattName = BluetoothAuditor.Utils.NameHelper.CleanDeviceName(gattName);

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
    /// SONDĂ ACTIVĂ PENTRU WHISPERPAIR (CVE-2025-36911)
    /// Testează dacă serviciul Google Fast Pair (0xFE2C) poate fi citit fără pairing/bonding.
    /// Dacă reușește pe un dispozitiv neîmperecheat, setează flag-ul FastPairUnauthenticatedReadConfirmed
    /// care permite ReconEngine să ridice încrederea la Probabil în triajul de după sondare.
    /// </summary>
    private static async Task ProbeFastPairUnauthenticatedReadAsync(GattDeviceService fastPairService, BluetoothDeviceRecord record)
    {
        Console.WriteLine("  -> [!] Serviciu Google Fast Pair (0xFE2C) detectat. Se testează accesul neautentificat...");

        var charsResult = await fastPairService.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
        if (charsResult.Status != GattCommunicationStatus.Success)
        {
            Console.WriteLine($"  -> Nu s-au putut enumera caracteristicile: {charsResult.Status}");
            record.Security.AuditNotes.Add($"Fast Pair: enumerare caracteristici eșuată ({charsResult.Status})");
            return;
        }

        bool unauthenticatedReadSuccess = false;
        string? successfulCharUuid = null;

        foreach (var ch in charsResult.Characteristics)
        {
            if (ch.CharacteristicProperties.HasFlag(GattCharacteristicProperties.Read))
            {
                try
                {
                    var readResult = await ch.ReadValueAsync(BluetoothCacheMode.Uncached);
                    if (readResult.Status == GattCommunicationStatus.Success)
                    {
                        unauthenticatedReadSuccess = true;
                        successfulCharUuid = ch.Uuid.ToString();
                        Console.WriteLine($"  -> [!] SUCCES: Citire neautentificată pe caracteristica {ch.Uuid}");
                        break;
                    }
                    else
                    {
                        Console.WriteLine($"  -> Citire eșuată pe {ch.Uuid}: {readResult.Status}");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  -> Excepție la citirea {ch.Uuid}: {ex.Message}");
                }
            }
        }

        if (unauthenticatedReadSuccess && !record.Security.IsPaired)
        {
            record.Security.AuditNotes.Add(
                $"CRITIC: Serviciu Fast Pair accesibil fără pairing pe caracteristica {successfulCharUuid}. " +
                $"Dispozitivul este un candidat puternic pentru WhisperPair (CVE-2025-36911).");
            
            // FLAG pentru ReconEngine: confirmare activă a vulnerabilității
            record.Security.FastPairUnauthenticatedReadConfirmed = true;
        }
        else if (unauthenticatedReadSuccess && record.Security.IsPaired)
        {
            record.Security.AuditNotes.Add(
                $"INFO: Serviciu Fast Pair accesibil, dar dispozitivul este deja împerecheat (protejat prin bonding).");
        }
        else
        {
            record.Security.AuditNotes.Add(
                "INFO: Serviciu Fast Pair prezent, dar toate caracteristicile necesită autentificare.");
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

---

## 📄 FIȘIERUL 6 (MODIFICAT): `Models/BluetoothDeviceRecord.cs`

**Doar modificarea**: adaugă proprietatea `FastPairUnauthenticatedReadConfirmed` în clasa `PassiveSecurityInfo`.

Găsește clasa `PassiveSecurityInfo` și adaugă această proprietate (după `AuditNotes`):

```csharp
public class PassiveSecurityInfo
{
    public BluetoothTransport Transport { get; set; } = BluetoothTransport.Unknown;

    public string ConnectionType
    {
        get => Transport switch
        {
            BluetoothTransport.BleAdvertising => "BLE (advertising pasiv)",
            BluetoothTransport.BleConnected => "BLE (conectat/împerecheat)",
            BluetoothTransport.BrEdrClassic => "BR/EDR (Classic)",
            _ => "Necunoscut"
        };
        set { /* setter gol pentru compatibilitate JSON */ }
    }

    public bool IsPaired { get; set; }
    public string? ProtectionLevel { get; set; }
    public string? GattAccess { get; set; }
    public List<string> ExposedServices { get; set; } = new();
    public List<string> AuditNotes { get; set; } = new();
    
    /// <summary>
    /// Flag setat de ActiveGattProber când sonda WhisperPair reușește:
    /// citire neautentificată pe serviciul Fast Pair (0xFE2C) pe un dispozitiv neîmperecheat.
    /// ReconEngine folosește acest flag pentru a ridica încrederea la Probabil în triajul
    /// de după sondarea activă, fără a se baza pe Model ID (care s-a dovedit instabil).
    /// </summary>
    public bool FastPairUnauthenticatedReadConfirmed { get; set; }
}
```

---

## 📄 FIȘIERUL 7 (MODIFICAT): `Analysis/ReconEngine.cs`

**Doar modificarea**: în metoda `MatchRule`, după calculul `confidence`, adaugă logica de ridicare pe baza flag-ului activ.

Găsește blocul final al metodei `MatchRule` (unde se calculează `confidence` și se returnează `VulnerabilityHypothesis`) și înlocuiește-l cu:

```csharp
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
if (rule.Id == "WHISPERPAIR-GFPS" && 
    rec.Security?.FastPairUnauthenticatedReadConfirmed == true)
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
```

---

## 📄 FIȘIERUL 8 (MODIFICAT): `Program.cs`

Înlocuiește complet. Gestionează erorile de parsing și adaugă al doilea triaj după activ.

```csharp
using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using BluetoothAuditor.Models;
using BluetoothAuditor.Data;
using BluetoothAuditor.PassiveDetection;
using BluetoothAuditor.ActiveDetection;
using BluetoothAuditor.Analysis;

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

        string baseDir = opts.BaseDirectory;

        // 1. Verificare dispozitive conectate la laptop
        await ConnectedDeviceChecker.CheckAndPrintConnectedAsync();

        // 2. Scanare pasivă
        var lookupStore = new PassiveLookupStore();
        var historyStore = new DeviceHistoryStore(
            Path.Combine(baseDir, "devices_db.json"),
            lookupStore);

        var passiveDetection = new PassiveDetectionService(lookupStore, historyStore);
        var detectedDevices = await passiveDetection.ExecuteAsync(opts);

        // Filtrare opțională pe o țintă anume
        var filteredDevices = detectedDevices
            .Where(d => opts.MatchesFilter(d.MacAddress, d.Name))
            .ToList();

        string scope = opts.ScanSeconds > 0 ? "in sesiune" : "din istoric (--no-scan)";
        Console.WriteLine($"[REZULTAT] Dispozitive {scope}: {detectedDevices.Count} (afisate/analizate: {filteredDevices.Count})");

        // 3. Triaj pasiv (ReconEngine) - PRIMUL TRIAJ
        if (opts.Connect)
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

        // 4. Scanare activă GATT
        if (opts.ActiveScan)
        {
            Console.WriteLine("\n[ACTIVE] Pornire sondare GATT...");
            Console.WriteLine("[INFO] ================================================");
            Console.WriteLine("[INFO] PENTRU REZULTATE CORECTE, ASIGURĂ-TE CĂ:");
            Console.WriteLine("[INFO]   1. Ținta BLE NU este conectată la laptop");
            Console.WriteLine("[INFO]   2. Ținta BLE NU este conectată la alt dispozitiv");
            Console.WriteLine("[INFO]   3. Ținta este în mod discoverable/pairing");
            Console.WriteLine("[INFO]   4. Ținta este în raza de acoperire (RSSI > -70 dBm)");
            Console.WriteLine("[INFO] ================================================\n");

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

                    await ActiveGattProber.ProbeAsync(device, timeoutSeconds: 15, maxRetries: 3);
                    device.LastScanMode = "Active";
                    probedCount++;
                }

                await historyStore.SaveAsync();
                Console.WriteLine($"\n[ACTIVE] Sondare GATT finalizata ({probedCount} dispozitive sondate). Istoricul a fost actualizat.");

                // ============================================================
                // AL DOILEA TRIAJ după sondarea activă
                // Rulează doar când avem și --connect și --active-scan și am sondat cel puțin un dispozitiv
                // ============================================================
                if (opts.Connect && probedCount > 0)
                {
                    Console.WriteLine("\n[RECON] Rulare triaj actualizat după sondarea activă...");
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

        return 0;
    }
}
```

---

## 📋 Checklist de implementare

1. ✅ Creează `Utils/NameHelper.cs` (fișier nou)
2. ✅ Înlocuiește `Models/ScanOptions.cs` (complet)
3. ✅ Înlocuiește `Models/ConnectedDeviceChecker.cs` (complet)
4. ✅ Modifică `Data/DeviceHistoryStore.cs` (3 puncte: using + ingestie + migrare)
5. ✅ Înlocuiește `ActiveDetection/ActiveGattProber.cs` (complet)
6. ✅ Modifică `Models/BluetoothDeviceRecord.cs` (adaugă `FastPairUnauthenticatedReadConfirmed`)
7. ✅ Modifică `Analysis/ReconEngine.cs` (blocul final al `MatchRule`)
8. ✅ Înlocuiește `Program.cs` (complet)

După implementare:
```bash
rmdir /s /q bin obj
dotnet build
```

Apoi testează:
```bash
# Test 1: eroare de parsing
dotnet run -- --scan

# Test 2: opțiune necunoscută
dotnet run -- --invalid

# Test 3: demo complet
dotnet run -- --scan=10 --debug --connect --active-scan
```

Succes! Dacă întâmpini erori de compilare, spune-mi și te ajut să le rezolvăm.