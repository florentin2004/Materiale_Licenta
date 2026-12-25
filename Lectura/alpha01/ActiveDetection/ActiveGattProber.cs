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
