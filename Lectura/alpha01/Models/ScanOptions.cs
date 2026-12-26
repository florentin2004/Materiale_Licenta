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
          --gui                    Interfață grafică WPF (GYO).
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
