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
