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
    public bool NoScan { get; private set; }
    public bool ActiveScan { get; private set; }
    public bool WhisperPoc { get; private set; }
    public int? FastPairModelId { get; private set; }
    public bool WhisperEncryptedOnly { get; private set; }
    public bool WhisperSelfTest { get; private set; }
    public bool ReportSelfTest { get; private set; }
    public bool Report { get; private set; }
    public string ReportPath { get; private set; } = "raport.json";
    public bool Connect { get; private set; }
    public string? ConnectFilter { get; private set; }
    public bool NoPrompt { get; private set; }
    public bool Fast { get; private set; }
    public bool Debug { get; private set; }
    public bool ShowHelp { get; private set; }
    public TimeSpan DeviceTimeout { get; private set; } = TimeSpan.FromSeconds(8);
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
                o.NoScan = true;
                o.ScanSeconds = 0;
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
                    o.ScanSeconds = s;
                else
                    result.Errors.Add($"Valoare invalidă pentru --scan: '{value}'. Se așteaptă un număr întreg pozitiv.");
            }
            else if (lower == "--active-scan") o.ActiveScan = true;
            else if (lower == "--whisper-selftest") o.WhisperSelfTest = true;
            else if (lower == "--report-selftest") o.ReportSelfTest = true;
            else if (lower == "--whisper-poc")
            {
                o.WhisperPoc = true;
                o.Connect = true;
            }
            else if (lower.StartsWith("--whisper-poc="))
            {
                o.WhisperPoc = true;
                o.Connect = true;
                string value = a[(a.IndexOf('=') + 1)..].Trim();
                if (!string.IsNullOrEmpty(value))
                    o.ConnectFilter = value;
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
            else if (lower is "--connect")
            {
                o.Connect = true;
            }
            else if (lower.StartsWith("--connect="))
            {
                o.Connect = true;
                string value = a[(a.IndexOf('=') + 1)..].Trim();
                if (!string.IsNullOrEmpty(value))
                    o.ConnectFilter = value;
            }
            else if (lower == "--no-prompt") o.NoPrompt = true;
            else if (lower == "--fast") o.Fast = true;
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

        return result;
    }

    /// <summary>True daca nu exista filtru sau daca MAC-ul / numele se potrivesc cu filtrul.</summary>
    public bool MatchesFilter(string? macAddress, string? name)
    {
        string? filter = ConnectFilter;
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

    public static void PrintHelp()
    {
        Console.WriteLine("""
        Utilizare:
          dotnet run -- [optiuni]

        Optiuni disponibile:
          --help, -h               Afiseaza acest mesaj de ajutor si iese.
          --scan=<secunde>         Durata scanarii pasive BLE (implicit: 8 secunde).
          --no-scan                Sare peste scanarea BLE (analizeaza doar istoricul din devices_db.json).
          --connect[=<filtru>]     Ruleaza triajul pasiv (ReconEngine) si salveaza candidatii in recon_targets.json.
          --active-scan            Ruleaza sondarea activa GATT (enumera serviciile, citeste 0x180A si testeaza 0xFE2C) pe tintele conectabile.
          --whisper-poc[=<MAC>]    PoC WhisperPair (CVE-2025-36911): scrie Key-based Pairing si citeste raspunsul. DOAR pe dispozitive proprii; necesita filtru MAC.
          --model-id=<id>          Seteaza manual Model ID-ul Fast Pair (decimal sau 0xHEX) pentru a incarca cheia Anti-Spoofing din catalog.
          --whisper-encrypted-only Testeaza doar cererea conforma specificatiei (ECDH + AES), fara variantele RAW.
          --whisper-selftest       Ruleaza testele deterministe (builder/parser/AES) fara hardware Bluetooth.
          --report-selftest        Ruleaza testele deterministe pentru raportul JSON (stari/riscuri/serializare).
          --report[=<fisier>]      Genereaza raportul JSON final (implicit: raport.json) cu stari Pass/Fail/Info si riscuri.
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
          dotnet run -- --scan=8 --connect=2CE2AD64 --report=raport.json
        """);
    }
}
