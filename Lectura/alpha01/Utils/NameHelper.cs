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
///   - ActiveGattProber (numele citit din Generic Access 0x2A00)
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
