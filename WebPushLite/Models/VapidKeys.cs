using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using WebPushLite.Utils;

namespace WebPushLite.Models;

/// <summary>
/// The application server's VAPID identity (RFC 8292): a contact subject and a P-256 key pair.
/// </summary>
public sealed class VapidKeys
{
    private static readonly TimeSpan DefaultExpiration = TimeSpan.FromHours(12);

    /// <summary>RFC 8292 section 2: the "exp" claim must be no more than 24 hours ahead.</summary>
    private static readonly TimeSpan MaxExpiration = TimeSpan.FromHours(24);

    private readonly ECParameters _parameters;

    /// <summary>Contact URI: a "mailto:" address or an "https:" URL.</summary>
    public string Subject { get; }

    /// <summary>Public key as base64url (65-byte uncompressed P-256 point). This is the
    /// applicationServerKey to pass to <c>pushManager.subscribe()</c> in the browser.</summary>
    public string PublicKey { get; }

    /// <summary>Private key as base64url (32 bytes). Keep it secret.</summary>
    public string PrivateKey { get; }

    /// <param name="subject">Contact URI for the application server: a "mailto:" address or an "https:" URL.</param>
    /// <param name="publicKey">Public key, base64url (base64 is accepted too).</param>
    /// <param name="privateKey">Private key, base64url (base64 is accepted too).</param>
    public VapidKeys(string subject, string publicKey, string privateKey)
    {
        ValidateSubject(subject);
        Subject = subject;

        var publicKeyBytes = Decode(publicKey, nameof(publicKey), "Public key");
        if (publicKeyBytes.Length != 65 || publicKeyBytes[0] != 0x04)
            throw new ArgumentException("Public key must be an uncompressed P-256 point (65 bytes, starting with 0x04).", nameof(publicKey));

        var privateKeyBytes = Decode(privateKey, nameof(privateKey), "Private key");
        if (privateKeyBytes.Length != 32)
            throw new ArgumentException("Private key must be 32 bytes long.", nameof(privateKey));

        _parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = publicKeyBytes.AsSpan(1, 32).ToArray(),
                Y = publicKeyBytes.AsSpan(33, 32).ToArray()
            },
            D = privateKeyBytes
        };

        // Fail fast if the keys are not a valid pair, rather than on the first send.
        try
        {
            using var ecdsa = ECDsa.Create(_parameters);
            var probe = new byte[] { 1, 2, 3 };
            if (!ecdsa.VerifyData(probe, ecdsa.SignData(probe, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256))
                throw new CryptographicException();
        }
        catch (CryptographicException e)
        {
            throw new ArgumentException("Public and private key do not form a valid P-256 key pair.", nameof(privateKey), e);
        }

        PublicKey = publicKeyBytes.EncodeToBase64Url();
        PrivateKey = privateKeyBytes.EncodeToBase64Url();
    }

    /// <summary>Creates a new random VAPID key pair. Store both keys: subscriptions are bound to the public key.</summary>
    /// <param name="subject">Contact URI for the application server: a "mailto:" address or an "https:" URL.</param>
    public static VapidKeys Generate(string subject)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = ecdsa.ExportParameters(true);
        byte[] publicKey = [0x04, ..p.Q.X!, ..p.Q.Y!];

        return new VapidKeys(subject, publicKey.EncodeToBase64Url(), p.D!.EncodeToBase64Url());
    }

    /// <summary>Creates a signed ES256 JWT for the given push service origin.</summary>
    /// <param name="audience">Origin of the push service, e.g. "https://fcm.googleapis.com".</param>
    /// <param name="expiration">Lifetime of the token; at most 24 hours. Defaults to 12 hours.</param>
    public string GenerateJwt(string audience, TimeSpan? expiration = null)
    {
        if (string.IsNullOrEmpty(audience))
            throw new ArgumentException("Audience is required.", nameof(audience));

        if (!Uri.IsWellFormedUriString(audience, UriKind.Absolute))
            throw new ArgumentException("Audience must be an absolute URL.", nameof(audience));

        var lifetime = expiration ?? DefaultExpiration;
        if (lifetime <= TimeSpan.Zero || lifetime > MaxExpiration)
            throw new ArgumentOutOfRangeException(nameof(expiration), "Expiration must be positive and at most 24 hours.");

        var exp = DateTimeOffset.UtcNow.Add(lifetime).ToUnixTimeSeconds();

        const string header = "{\"typ\":\"JWT\",\"alg\":\"ES256\"}";
        var payload = "{\"aud\":" + JsonString(audience)
                      + ",\"exp\":" + exp.ToString(CultureInfo.InvariantCulture)
                      + ",\"sub\":" + JsonString(Subject) + "}";

        var signingInput = Encoding.UTF8.GetBytes(header).EncodeToBase64Url() + "."
                           + Encoding.UTF8.GetBytes(payload).EncodeToBase64Url();

        using var ecdsa = ECDsa.Create(_parameters);
        // .NET produces the IEEE P1363 (r || s) signature format that JWS ES256 requires.
        var signature = ecdsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256);

        return signingInput + "." + signature.EncodeToBase64Url();
    }

    private static void ValidateSubject(string subject)
    {
        if (string.IsNullOrEmpty(subject))
            throw new ArgumentException("Subject cannot be empty.", nameof(subject));

        var isMailto = subject.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) && subject.Length > "mailto:".Length;
        var isHttps = Uri.TryCreate(subject, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps;

        if (!isMailto && !isHttps)
            throw new ArgumentException("Subject must be a \"mailto:\" address or an \"https:\" URL.", nameof(subject));
    }

    private static byte[] Decode(string value, string paramName, string displayName)
    {
        if (string.IsNullOrEmpty(value))
            throw new ArgumentException($"{displayName} cannot be empty.", paramName);

        try
        {
            return value.DecodeFromBase64Url();
        }
        catch (FormatException e)
        {
            throw new ArgumentException($"{displayName} is not valid base64url.", paramName, e);
        }
    }

    private static string JsonString(string value)
    {
        var sb = new StringBuilder(value.Length + 2).Append('"');
        foreach (var c in value)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20)
                        sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else
                        sb.Append(c);
                    break;
            }
        }
        return sb.Append('"').ToString();
    }
}
