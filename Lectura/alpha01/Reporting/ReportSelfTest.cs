using System;
using System.Collections.Generic;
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

        return results;
    }

    private static void Check(List<string> results, string name, bool ok)
    {
        results.Add($"{(ok ? "OK  " : "FAIL")} {name}");
    }
}
