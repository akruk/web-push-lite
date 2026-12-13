using System;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using WebPushLite.Models;
using WebPushLite.Utils;

[assembly: InternalsVisibleTo("WebPushLite.Tests")]

namespace WebPushLite;

/// <summary>
/// Message encryption for Web Push, as specified by RFC 8291 using the
/// "aes128gcm" content coding from RFC 8188 (single record).
/// </summary>
internal static class WebPushEncryptor
{
    internal const string ContentEncoding = "aes128gcm";

    /// <summary>Record size advertised in the aes128gcm header.</summary>
    internal const int RecordSize = 4096;

    private static readonly byte[] RecordSizeBytes = [0x00, 0x00, 0x10, 0x00]; // 4096 as uint32 big-endian

    private const int KeyLength = 65;    // uncompressed P-256 point
    private const int AuthLength = 16;
    private const int SaltLength = 16;
    private const int TagLength = 16;
    private const int HeaderLength = SaltLength + 4 + 1 + KeyLength; // salt || rs || idlen || keyid = 86

    /// <summary>
    /// Largest plaintext that fits in a single record: RFC 8291 section 4 limits
    /// the encrypted body to 4096 bytes, which leaves room for the header, the
    /// 0x02 padding delimiter and the AES-GCM tag.
    /// </summary>
    internal const int MaxPayloadLength = RecordSize - HeaderLength - 1 - TagLength; // 3993

    /// <param name="payload">Plaintext to encrypt; may be empty.</param>
    /// <param name="uaPublicKeyBase64Url">Subscription "p256dh" key (base64url, 65-byte uncompressed point).</param>
    /// <param name="authSecretBase64Url">Subscription "auth" secret (base64url, 16 bytes).</param>
    internal static EncryptedWebPushMessage Encrypt(byte[] payload, string uaPublicKeyBase64Url, string authSecretBase64Url)
    {
        using var server = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        var salt = new byte[SaltLength];
        using (var rng = RandomNumberGenerator.Create())
            rng.GetBytes(salt);

        return Encrypt(payload, uaPublicKeyBase64Url, authSecretBase64Url, server, salt);
    }

    /// <summary>
    /// Deterministic variant: the caller supplies the application server's ephemeral
    /// key pair and the salt. Used directly only by tests (RFC 8291 Appendix A).
    /// </summary>
    internal static EncryptedWebPushMessage Encrypt(
        byte[] payload,
        string uaPublicKeyBase64Url,
        string authSecretBase64Url,
        ECDiffieHellman server,
        byte[] salt)
    {
        if (payload == null)
            throw new ArgumentNullException(nameof(payload));

        if (payload.Length > MaxPayloadLength)
            throw new ArgumentException(
                $"Payload is {payload.Length} bytes; Web Push allows at most {MaxPayloadLength} bytes of plaintext.",
                nameof(payload));

        if (salt == null || salt.Length != SaltLength)
            throw new ArgumentException($"Salt must be {SaltLength} bytes.", nameof(salt));

        var uaPublic = DecodeKey(uaPublicKeyBase64Url, nameof(uaPublicKeyBase64Url), "p256dh");
        if (uaPublic.Length != KeyLength || uaPublic[0] != 0x04)
            throw new ArgumentException(
                "User agent public key (p256dh) must be an uncompressed P-256 point (65 bytes, starting with 0x04).",
                nameof(uaPublicKeyBase64Url));

        var authSecret = DecodeKey(authSecretBase64Url, nameof(authSecretBase64Url), "auth");
        if (authSecret.Length != AuthLength)
            throw new ArgumentException("Auth secret must be 16 bytes.", nameof(authSecretBase64Url));

        var serverParams = server.ExportParameters(false);
        byte[] asPublic = [0x04, ..serverParams.Q.X!, ..serverParams.Q.Y!];

        using var uaPublicOnly = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = uaPublic.AsSpan(1, 32).ToArray(),
                Y = uaPublic.AsSpan(33, 32).ToArray()
            }
        });

        // PRK_key = HMAC-SHA-256(auth_secret, ecdh_secret)
        byte[] prkKey = server.DeriveKeyFromHmac(uaPublicOnly.PublicKey, HashAlgorithmName.SHA256, authSecret);

        // key_info = "WebPush: info" || 0x00 || ua_public || as_public
        // IKM = HMAC-SHA-256(PRK_key, key_info || 0x01)
        byte[] ikm = HmacSha256(prkKey, [.."WebPush: info\0"u8, ..uaPublic, ..asPublic, 0x01]);

        // PRK = HMAC-SHA-256(salt, IKM)
        byte[] prk = HmacSha256(salt, ikm);

        // CEK = HMAC-SHA-256(PRK, "Content-Encoding: aes128gcm" || 0x00 || 0x01)[0..15]
        byte[] cek = HmacSha256(prk, [.."Content-Encoding: aes128gcm\0"u8, 0x01], 16);

        // NONCE = HMAC-SHA-256(PRK, "Content-Encoding: nonce" || 0x00 || 0x01)[0..11]
        byte[] nonce = HmacSha256(prk, [.."Content-Encoding: nonce\0"u8, 0x01], 12);

        // Single (and therefore last) record: plaintext || 0x02, no extra padding.
        byte[] plaintext = [..payload, 0x02];
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagLength];
        using (var aes = new AesGcm(cek))
            aes.Encrypt(nonce, plaintext, ciphertext, tag);

        // Header: salt(16) || rs(uint32 BE) || idlen(1) || keyid = as_public(65)
        byte[] body =
        [
            ..salt,
            ..RecordSizeBytes,
            (byte)asPublic.Length,
            ..asPublic,
            ..ciphertext,
            ..tag
        ];

        return new EncryptedWebPushMessage(ContentEncoding, body, asPublic, salt);
    }

    internal static byte[] HmacSha256(byte[] key, byte[] data, int length = 32)
    {
        using var hmac = new HMACSHA256(key);
        var hash = hmac.ComputeHash(data);
        return length < hash.Length ? hash[..length] : hash;
    }

    private static byte[] DecodeKey(string value, string paramName, string displayName)
    {
        if (string.IsNullOrEmpty(value))
            throw new ArgumentException($"Subscription '{displayName}' key is required.", paramName);

        try
        {
            return value.DecodeFromBase64Url();
        }
        catch (FormatException e)
        {
            throw new ArgumentException($"Subscription '{displayName}' key is not valid base64url.", paramName, e);
        }
    }
}
