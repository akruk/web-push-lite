using System.Security.Cryptography;
using WebPushLite.Utils;

namespace WebPushLite.Tests;

/// <summary>
/// Independent RFC 8291 / RFC 8188 decryption, written from the spec using only
/// framework primitives so it does not share code with the library under test.
/// </summary>
internal static class TestCrypto
{
    public static byte[] Decrypt(byte[] body, ECDiffieHellman uaKey, byte[] authSecret)
    {
        var salt = body[..16];
        var recordSize = (body[16] << 24) | (body[17] << 16) | (body[18] << 8) | body[19];
        int idLen = body[20];
        var asPublic = body[21..(21 + idLen)];
        var record = body[(21 + idLen)..];

        Assert.That(recordSize, Is.GreaterThanOrEqualTo(record.Length), "record must fit in the advertised record size");

        var uaParams = uaKey.ExportParameters(false);
        byte[] uaPublic = [0x04, ..uaParams.Q.X!, ..uaParams.Q.Y!];

        using var asPublicKey = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = asPublic[1..33], Y = asPublic[33..65] }
        });

        var ecdhSecret = uaKey.DeriveRawSecretAgreement(asPublicKey.PublicKey);
        var prkKey = HMACSHA256.HashData(authSecret, ecdhSecret);
        var ikm = HMACSHA256.HashData(prkKey, (byte[])[.."WebPush: info\0"u8, ..uaPublic, ..asPublic, 1]);
        var prk = HMACSHA256.HashData(salt, ikm);
        var cek = HMACSHA256.HashData(prk, (byte[])[.."Content-Encoding: aes128gcm\0"u8, 1])[..16];
        var nonce = HMACSHA256.HashData(prk, (byte[])[.."Content-Encoding: nonce\0"u8, 1])[..12];

        var plaintext = new byte[record.Length - 16];
        using (var aes = new AesGcm(cek, 16))
            aes.Decrypt(nonce, record[..^16], record[^16..], plaintext);

        // Last record: strip trailing zero padding, then require the 0x02 delimiter.
        var end = plaintext.Length - 1;
        while (end >= 0 && plaintext[end] == 0) end--;
        Assert.That(end, Is.GreaterThanOrEqualTo(0));
        Assert.That(plaintext[end], Is.EqualTo(0x02), "last record must end with the 0x02 delimiter");
        return plaintext[..end];
    }

    public static ECDiffieHellman CreateUserAgentKey(out string p256dh)
    {
        var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var p = key.ExportParameters(false);
        p256dh = ((byte[])[0x04, ..p.Q.X!, ..p.Q.Y!]).EncodeToBase64Url();
        return key;
    }

    public static string RandomAuth(out byte[] auth)
    {
        auth = RandomNumberGenerator.GetBytes(16);
        return auth.EncodeToBase64Url();
    }
}
