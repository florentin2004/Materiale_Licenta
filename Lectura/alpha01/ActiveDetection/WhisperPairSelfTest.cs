using System;
using System.Collections.Generic;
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

        return results;
    }

    private static void Check(List<string> results, string name, bool ok)
    {
        results.Add($"{(ok ? "OK  " : "FAIL")} {name}");
    }
}
