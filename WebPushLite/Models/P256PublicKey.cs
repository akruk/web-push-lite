using System;
using System.Security.Cryptography;
using WebPushLite.Utils;

namespace WebPushLite.Models;

/// <summary>
/// A P-256 public key as an uncompressed point (0x04 || X || Y, 65 bytes),
/// the form Web Push uses for both subscription and VAPID keys.
/// </summary>
internal sealed class P256PublicKey
{
    internal const int Length = 65;
    private const int CoordinateLength = 32;

    private readonly byte[] _bytes;

    private P256PublicKey(byte[] bytes) => _bytes = bytes;

    /// <summary>The 65-byte uncompressed point.</summary>
    public ReadOnlySpan<byte> Bytes => _bytes;

    /// <summary>Decodes and validates a base64url key, reporting problems against <paramref name="paramName"/>.</summary>
    public static P256PublicKey Parse(string? base64Url, string paramName, string description)
    {
        var bytes = base64Url.DecodeBase64UrlArgument(paramName, description);
        if (bytes.Length != Length || bytes[0] != 0x04)
            throw new ArgumentException(
                $"{description} must be an uncompressed P-256 point (65 bytes, starting with 0x04).", paramName);

        return new P256PublicKey(bytes);
    }

    public static P256PublicKey FromParameters(ECParameters parameters) =>
        new([0x04, ..parameters.Q.X!, ..parameters.Q.Y!]);

    /// <summary>Key parameters for the .NET crypto APIs; pass <paramref name="privateKey"/> to include the private part.</summary>
    public ECParameters ToParameters(byte[]? privateKey = null) => new()
    {
        Curve = ECCurve.NamedCurves.nistP256,
        Q = new ECPoint
        {
            X = _bytes.AsSpan(1, CoordinateLength).ToArray(),
            Y = _bytes.AsSpan(1 + CoordinateLength, CoordinateLength).ToArray()
        },
        D = privateKey
    };

    public string ToBase64Url() => _bytes.EncodeToBase64Url();
}
