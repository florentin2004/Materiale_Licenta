using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;

namespace BluetoothAuditor;

public class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Any(a => string.Equals(a, "--gui", StringComparison.OrdinalIgnoreCase)))
        {
            var app = new System.Windows.Application();
            app.ShutdownMode = System.Windows.ShutdownMode.OnMainWindowClose;
            app.Run(new GuiWpf.MainWindow());
            return 0;
        }

        return RunCliAsync(args).GetAwaiter().GetResult();
    }

    internal static async Task<int> RunCliAsync(string[] args)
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
