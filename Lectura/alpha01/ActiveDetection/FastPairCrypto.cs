using System;
using System.Security.Cryptography;

namespace BluetoothAuditor;

/// <summary>
/// Helperi cripto folosiți de PoC-ul WhisperPair.
///
/// Implementare deliberat limitată: conține doar derivarea cheii de sesiune și
/// AES-128-ECB pe un singur bloc. Generarea perechii ECDH și obținerea cheii
/// publice Anti-Spoofing rămân în plan (vezi flux.md §4), deoarece strategiile
/// RAW testate aici nu folosesc cheia publică.
/// </summary>
public static class FastPairCrypto
{
    /// <summary>
    /// Conform specificației Fast Pair: cheia AES de 128 de biți este
    /// SHA-256(coordonata x a secretului ECDH), trunchiat la 16 octeți.
    /// </summary>
    public static byte[] DeriveSessionKeyFromX(byte[] xCoordinate)
    {
        ArgumentNullException.ThrowIfNull(xCoordinate);

        byte[] hash = SHA256.HashData(xCoordinate);
        byte[] key = new byte[16];
        Array.Copy(hash, key, 16);
        return key;
    }

    /// <summary>AES-128-ECB, exact un bloc de 16 octeți, fără padding.</summary>
    public static byte[] EncryptBlock(byte[] key, byte[] block)
    {
        ValidateBlock(key, block);
        using Aes aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        return aes.EncryptEcb(block, PaddingMode.None);
    }

    /// <summary>AES-128-ECB, exact un bloc de 16 octeți, fără padding.</summary>
    public static byte[] DecryptBlock(byte[] key, byte[] block)
    {
        ValidateBlock(key, block);
        using Aes aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        return aes.DecryptEcb(block, PaddingMode.None);
    }

    private static void ValidateBlock(byte[] key, byte[] block)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(block);
        if (key.Length != 16)
            throw new ArgumentException("Cheia AES trebuie să aibă exact 16 octeți.", nameof(key));
        if (block.Length != 16)
            throw new ArgumentException("Blocul AES trebuie să aibă exact 16 octeți.", nameof(block));
    }
}
