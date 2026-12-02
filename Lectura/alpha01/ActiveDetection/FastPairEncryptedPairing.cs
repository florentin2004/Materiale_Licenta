using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;

namespace BluetoothAuditor;

/// <summary>
/// Implementarea completă a cererii Fast Pair Key-based Pairing, portată din
/// toolkit-ul oficial KU Leuven-COSIC (<c>toolkit-server/src/protocol.ts</c>).
///
/// Spre deosebire de PoC-ul RAW din <see cref="KeyBasedPairingProber"/>, aici se
/// generează o pereche ECDH P-256 efemeră, se derivează cheia de sesiune cu
/// cheia publică Anti-Spoofing a providerului și se criptează cererea cu
/// AES-128-ECB. Exact aici era blocajul testelor pe Philips TAT3509: dispozitivul
/// decompose corect cererile plaintext și le ignoră, conform specificației.
///
/// Cod demonstrativ, rulat doar pe dispozitive propriare / autorizate.
/// Nu scrie Account Key, nu face pairing BR/EDR și nu întrerupe conexiuni.
/// </summary>
public static class FastPairEncryptedPairing
{
    /// <summary>[0x00][0x00][adresă BLE x6][nonce x8] = 16 octeți.</summary>
    public const int RequestLength = 16;

    /// <summary>Punct P-256 necomprimat fără prefixul 0x04: X(32) || Y(32).</summary>
    public const int PublicKeyLength = 64;

    /// <summary>Cererea criptată urmată de cheia publică efemeră: 16 + 64.</summary>
    public const int PayloadLength = RequestLength + PublicKeyLength;

    public sealed record EphemeralKey(byte[] Private, byte[] Public);

    public sealed record EncryptedRequest(byte[] Payload, byte[] SessionKey, byte[] Nonce);

    /// <summary>Generează o pereche ECDH P-256 efemeră, exact ca <c>createECDH("prime256v1")</c>.</summary>
    public static EphemeralKey GenerateEphemeralKeyPair()
    {
        using ECDiffieHellman ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        ECParameters p = ecdh.ExportParameters(includePrivateParameters: true);
        return new EphemeralKey(p.D!, Concat(p.Q.X!, p.Q.Y!));
    }

    /// <summary>
    /// Construiește o pereche deterministă din vectori de test (cheie privată +
    /// coordonatele cheii publice), fără a folosi generatorul de chei al sistemului.
    /// </summary>
    public static EphemeralKey CreateEphemeralKeyPair(byte[] privateKey, byte[] publicKey)
    {
        if (privateKey.Length != 32)
            throw new ArgumentException("Cheia privată P-256 trebuie să aibă 32 de octeți.", nameof(privateKey));
        if (publicKey.Length != PublicKeyLength)
            throw new ArgumentException($"Cheia publică trebuie să aibă {PublicKeyLength} de octeți.", nameof(publicKey));

        (byte[] x, byte[] y) = Split(publicKey);
        var privateParameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = privateKey,
            Q = new ECPoint { X = x, Y = y }
        };

        using ECDiffieHellman ecdh = ECDiffieHellman.Create();
        ecdh.ImportParameters(privateParameters);
        ECParameters exported = ecdh.ExportParameters(includePrivateParameters: true);
        return new EphemeralKey(exported.D!, Concat(exported.Q.X!, exported.Q.Y!));
    }

    /// <summary>
    /// Derivează cheia AES-128 conform specificației Fast Pair:
    /// primele 16 octeți din SHA-256(coordonata x a secretului ECDH).
    /// </summary>
    public static byte[] DeriveSessionKey(EphemeralKey ephemeral, byte[] providerPublicKey)
    {
        if (providerPublicKey.Length != PublicKeyLength)
            throw new ArgumentException($"Cheia publică Anti-Spoofing trebuie să aibă {PublicKeyLength} de octeți.",
                nameof(providerPublicKey));

        (byte[] px, byte[] py) = Split(providerPublicKey);
        (byte[] ex, byte[] ey) = Split(ephemeral.Public);
        using ECDiffieHellman seeker = ECDiffieHellman.Create();
        seeker.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = ephemeral.Private,
            Q = new ECPoint { X = ex, Y = ey }
        });

        using ECDiffieHellman provider = ECDiffieHellman.Create();
        provider.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = px, Y = py }
        });

        byte[] xCoordinate = seeker.DeriveRawSecretAgreement(provider.PublicKey);
        return FastPairCrypto.DeriveSessionKeyFromX(xCoordinate);
    }

    /// <summary>
    /// Construiește payload-ul de 80 de octeți scris în FE2C1234:
    /// AES-128-ECB([00][00][adresă][nonce]) || cheie publică efemeră (fără 0x04).
    /// </summary>
    public static EncryptedRequest BuildRequest(
        string providerMac,
        byte[] providerPublicKey,
        EphemeralKey? ephemeral = null,
        byte[]? nonce = null)
    {
        ephemeral ??= GenerateEphemeralKeyPair();
        nonce ??= RandomNumberGenerator.GetBytes(8);
        if (nonce.Length != 8)
            throw new ArgumentException("Nonce-ul Fast Pair are exact 8 octeți.", nameof(nonce));

        byte[] key = DeriveSessionKey(ephemeral, providerPublicKey);

        byte[] raw = new byte[RequestLength];
        raw[0] = 0x00; // KEY_BASED_PAIRING_REQUEST
        raw[1] = 0x00; // flags: initiate bonding, fără "retroactive"
        Array.Copy(ParseMac(providerMac), 0, raw, 2, 6);
        Array.Copy(nonce, 0, raw, 8, 8);

        byte[] ciphertext = FastPairCrypto.EncryptBlock(key, raw);
        byte[] payload = new byte[PayloadLength];
        Array.Copy(ciphertext, 0, payload, 0, RequestLength);
        Array.Copy(ephemeral.Public, 0, payload, RequestLength, PublicKeyLength);

        return new EncryptedRequest(payload, key, nonce);
    }

    /// <summary>
    /// Decriptează răspunsul providerului ([0x01][BR/EDR addr x6][zero x9])
    /// cu cheia de sesiune derivată mai devreme.
    /// </summary>
    public static string? DecryptResponse(byte[] sessionKey, byte[] notification)
    {
        if (sessionKey.Length != 16 || notification.Length != RequestLength)
            return null;

        byte[] plain = FastPairCrypto.DecryptBlock(sessionKey, notification);
        if (plain[0] != 0x01)
            return null;

        return FormatMac(plain, 1);
    }

    private static (byte[] X, byte[] Y) Split(byte[] uncompressed)
    {
        byte[] x = new byte[32];
        byte[] y = new byte[32];
        Array.Copy(uncompressed, 0, x, 0, 32);
        Array.Copy(uncompressed, 32, y, 0, 32);
        return (x, y);
    }

    private static byte[] Concat(byte[] x, byte[] y)
    {
        byte[] result = new byte[64];
        Array.Copy(x, 0, result, 0, 32);
        Array.Copy(y, 0, result, 32, 32);
        return result;
    }

    private static byte[] ParseMac(string mac)
    {
        string hex = new string(mac.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (hex.Length != 12)
            throw new ArgumentException($"Adresa MAC trebuie să aibă 12 cifre hex: '{mac}'.", nameof(mac));
        return Convert.FromHexString(hex);
    }

    private static string FormatMac(byte[] data, int offset)
    {
        return string.Join(":", data.Skip(offset).Take(6)
            .Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));
    }
}

/// <summary>
/// Catalogul celor 25 de modele cu chei publice Anti-Spoofing, extras din
/// cache-ul oficial <c>toolkit-server/device-info.json</c> al harness-ului
/// KU Leuven. Este necesar pentru că cererea criptată nu poate fi construită
/// fără cheia publică a providerului pentru acel Model ID.
/// </summary>
public static class FastPairCatalog
{
    public sealed record Model(int ModelId, string Name, string Vendor, string PublicKeyHex);

    public static IReadOnlyList<Model> Load(string path)
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(path));
        var models = new List<Model>();
        foreach (JsonElement item in doc.RootElement.GetProperty("models").EnumerateArray())
        {
            models.Add(new Model(
                item.GetProperty("modelId").GetInt32(),
                item.GetProperty("name").GetString() ?? string.Empty,
                item.GetProperty("vendor").GetString() ?? string.Empty,
                item.GetProperty("publicKey").GetString() ?? string.Empty));
        }
        return models;
    }

    public static Model? Find(IReadOnlyList<Model> catalog, int modelId) =>
        catalog.FirstOrDefault(m => m.ModelId == modelId);
}
