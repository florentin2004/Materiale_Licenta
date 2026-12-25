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
