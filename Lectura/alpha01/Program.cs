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

        string baseDir = opts.BaseDirectory;

        // 1. Verificare dispozitive conectate la laptop -> doar in consola, fara salvare in JSON
        await ConnectedDeviceChecker.CheckAndPrintConnectedAsync();

        // 2. Scanare pasiva (--scan=...); serviciul salveaza istoricul
        var lookupStore = new PassiveLookupStore();
        var historyStore = new DeviceHistoryStore(
            Path.Combine(baseDir, "devices_db.json"),
            lookupStore);

        var passiveDetection = new PassiveDetectionService(lookupStore, historyStore);
        var detectedDevices = await passiveDetection.ExecuteAsync(opts);

        // Filtrare optionala pe o tinta anume (--connect=<filtru>)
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
                Console.WriteLine($"\n[ACTIVE] Sondare GATT finalizata ({probedCount} dispozitive sondate). Istoricul devices_db.json a fost actualizat.");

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
