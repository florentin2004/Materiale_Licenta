using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace BluetoothAuditor;

/// <summary>
/// Teste deterministe, fără hardware, pentru builder-ul de cereri și parserul
/// de răspuns. Se rulează cu --whisper-selftest pe Windows (dotnet run).
/// </summary>
public static class WhisperPairSelfTest
{
    public static IReadOnlyList<string> Run()
    {
        var results = new List<string>();

        // Extracted 16-byte request: [type][flags][provider BLE addr x6][salt x8]
        var (raw, rawSecret) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.RawKbp, "C4:02:2C:E2:AD:64");

        Check(results, "RAW.request.length", raw.Length == 16);
        Check(results, "RAW.type", raw[0] == 0x00);
        Check(results, "RAW.flags", raw[1] == 0x11);
        Check(results, "RAW.address", Convert.ToHexString(raw, 2, 6) == "C4022CE2AD64");
        Check(results, "RAW.salt.is.nonzero", Convert.ToHexString(raw, 8, 8) != "0000000000000000");
        Check(results, "RAW.secret.padding", Convert.ToHexString(rawSecret, 8, 8) == "0000000000000000");

        var (retro, retroSecret) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.Retroactive, "C4022CE2AD64", "112233445566");
        Check(results, "RETRO.flags", retro[1] == 0x0A);
        Check(results, "RETRO.seeker", Convert.ToHexString(retro, 8, 6) == "112233445566");
        Check(results, "RETRO.secret.length", retroSecret.Length == 16);

        var (extended, _) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.Extended, "C4022CE2AD64");
        Check(results, "EXT.flags", extended[1] == 0x10);

        var (noFlags, _) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.NoFlags, "C4022CE2AD64");
        Check(results, "NOFLAGS.flags", noFlags[1] == 0x00);
        Check(results, "NOFLAGS.address", Convert.ToHexString(noFlags, 2, 6) == "C4022CE2AD64");

        var (bondOnly, _) = KeyBasedPairingProber.BuildRequest(
            WhisperPairStrategy.InitiateBondingOnly, "C4022CE2AD64");
        Check(results, "BONDONLY.flags", bondOnly[1] == 0x01);
        Check(results, "BONDONLY.salt", Convert.ToHexString(bondOnly, 8, 8) != "0000000000000000");

        // Răspuns standard: [0x01][BR/EDR addr x6]
        byte[] standard = Convert.FromHexString("01A457A0DA601D000000000000000000");
        Check(results, "parse.standard",
            KeyBasedPairingProber.ParseProviderAddress(standard) == "A4:57:A0:DA:60:1D");

        // Răspuns extins: [0x02][?][count=1][BR/EDR addr x6]
        byte[] ext = Convert.FromHexString("0200011122334455660000000000");
        Check(results, "parse.extended",
            KeyBasedPairingProber.ParseProviderAddress(ext) == "11:22:33:44:55:66");

        // Răspuns criptat: AES-128-ECB(salt||0000...) peste răspunsul standard.
        byte[] plain = Convert.FromHexString("01A457A0DA601D000000000000000000");
        byte[] cipher = FastPairCrypto.EncryptBlock(rawSecret, plain);
        Check(results, "parse.encrypted",
            KeyBasedPairingProber.ParseProviderAddress(cipher, rawSecret) == "A4:57:A0:DA:60:1D");

        // Vector NIST AES-128-ECB.
        byte[] nistKey = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] nistPlain = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        byte[] nistCipher = Convert.FromHexString("69C4E0D86A7B0430D8CDB78070B4C55A");
        Check(results, "aes.nist.vector",
            Convert.ToHexString(FastPairCrypto.EncryptBlock(nistKey, nistPlain)) == Convert.ToHexString(nistCipher));
        Check(results, "aes.roundtrip",
            Convert.ToHexString(FastPairCrypto.DecryptBlock(nistKey, nistCipher)) == Convert.ToHexString(nistPlain));

        // Derivarea cheii: SHA-256(x)[0..15].
        byte[] x = Convert.FromHexString("01020304");
        byte[] expectedKey = SHA256.HashData(x).AsSpan(0, 16).ToArray();
        Check(results, "crypto.session.key",
            Convert.ToHexString(FastPairCrypto.DeriveSessionKeyFromX(x)) == Convert.ToHexString(expectedKey));

        // --- Protocol criptat complet (vector generat independent, Python cryptography) ---
        // Cheia publică Anti-Spoofing a Beats Solo Buds (Apple), Model ID 6980580,
        // din cache-ul oficial al harness-ului KU Leuven.
        const string providerPub =
            "E8669D357CEA10BCDAC4A5323BAB90D8C2202D0A6A15DDC7E6FF395508F87602DF42E58EC77548CB341D3A2293D78A2C69A5E8A906439576F86E3A2E2C20B910";
        const string ephPriv =
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
        const string ephPub =
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
        const string expectedAesKey = "509438B510D65F23A13E4F3BE69DBE1B";
        const string expectedCipher = "5A22256A826452A685DEFE44A1038B0B";
        const string expectedResponseCipher = "20B3173414F724E82A3B057B1276D4E6";

        var ephemeral = FastPairEncryptedPairing.CreateEphemeralKeyPair(
            Convert.FromHexString(ephPriv), Convert.FromHexString(ephPub));
        byte[] aesKey = FastPairEncryptedPairing.DeriveSessionKey(
            ephemeral, Convert.FromHexString(providerPub));

        Check(results, "ecdh.session.key",
            Convert.ToHexString(aesKey) == expectedAesKey);

        var encrypted = FastPairEncryptedPairing.BuildRequest(
            "C4:02:2C:E2:AD:64", Convert.FromHexString(providerPub),
            ephemeral, Convert.FromHexString("0001020304050607"));

        Check(results, "ecdh.payload.length", encrypted.Payload.Length == 80);
        Check(results, "ecdh.payload.ciphertext",
            Convert.ToHexString(encrypted.Payload, 0, 16) == expectedCipher);
        Check(results, "ecdh.payload.publickey",
            Convert.ToHexString(encrypted.Payload, 16, 64) == ephPub);
        Check(results, "ecdh.response.decrypt",
            FastPairEncryptedPairing.DecryptResponse(
                aesKey, Convert.FromHexString(expectedResponseCipher)) == "18:9C:2C:E2:AD:64");
        Check(results, "ecdh.response.wrong.type",
            FastPairEncryptedPairing.DecryptResponse(
                aesKey, Convert.FromHexString("00000000000000000000000000000000")) == null);

        string catalogPath = Path.Combine(AppContext.BaseDirectory, "fastpair_models.json");
        if (File.Exists(catalogPath))
        {
            var catalog = FastPairCatalog.Load(catalogPath);
            Check(results, "catalog.count", catalog.Count == 26);
            var beats = FastPairCatalog.Find(catalog, 6980580);
            Check(results, "catalog.beats.key",
                beats != null && beats.PublicKeyHex.Equals(providerPub, StringComparison.OrdinalIgnoreCase));
            var tat3509 = FastPairCatalog.Find(catalog, 11125027);
            Check(results, "catalog.tat3509.key",
                tat3509 != null && tat3509.PublicKeyHex.Equals(
                    "a440c52b533eada8cdc6bb5e2caacc85e4053e254af0fb131e17d26530262ef9d3bd3a3ba8bad9a131eed6c57c616a8887bddf605730ed915508e711222904a1",
                    StringComparison.OrdinalIgnoreCase));
        }
        else
        {
            Check(results, "catalog.present", false);
        }

        return results;
    }

    private static void Check(List<string> results, string name, bool ok)
    {
        results.Add($"{(ok ? "OK  " : "FAIL")} {name}");
    }
}
