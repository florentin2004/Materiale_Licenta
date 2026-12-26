using System.IO;
using System.Text.Json;

namespace BluetoothAuditor;

/// <summary>O intrare din whisper_targets.json: MAC + Model ID optional.</summary>
public sealed record WhisperTargetEntry(string Mac, int? ModelId, string? Name);

/// <summary>
/// Configurează rulare --whisper fără argumente lungi.
/// Fișierul e opțional; dacă lipsește, se folosește candidatul unic de la triaj.
/// </summary>
public static class WhisperTargetConfig
{
    public static string FilePath => Path.Combine(AppContext.BaseDirectory, "whisper_targets.json");

    /// <summary>Întoarce prima intrare validă, sau null dacă fișierul nu există/e gol.</summary>
    public static WhisperTargetEntry? LoadFirst()
    {
        if (!File.Exists(FilePath))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(FilePath));
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("targets", out var array) ||
                array.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            foreach (var element in array.EnumerateArray())
            {
                if (element.ValueKind != JsonValueKind.Object)
                    continue;

                string? mac = ReadString(element, "mac");
                if (string.IsNullOrWhiteSpace(mac))
                    continue;

                int? modelId = null;
                if (element.TryGetProperty("modelId", out var mid))
                {
                    if (mid.ValueKind == JsonValueKind.Number && mid.TryGetInt32(out int number))
                        modelId = number;
                    else if (mid.ValueKind == JsonValueKind.String &&
                             int.TryParse(mid.GetString(), out int parsed))
                        modelId = parsed;
                }

                return new WhisperTargetEntry(mac.Trim(), modelId, ReadString(element, "name"));
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WHISPER] whisper_targets.json invalid: {ex.Message}");
        }

        return null;
    }

    private static string? ReadString(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
