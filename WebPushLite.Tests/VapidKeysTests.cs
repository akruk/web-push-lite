using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WebPushLite.Models;
using WebPushLite.Utils;

namespace WebPushLite.Tests;

public class VapidKeysTests
{
    [Test]
    public void GenerateJwt_IsVerifiableEs256TokenWithExpectedClaims()
    {
        var keys = VapidKeys.Generate("mailto:ops@example.com");

        var jwt = keys.GenerateJwt("https://push.example.net:8443", TimeSpan.FromHours(1));
        var parts = jwt.Split('.');

        Assert.That(parts, Has.Length.EqualTo(3));

        using var header = JsonDocument.Parse(parts[0].DecodeFromBase64Url());
        Assert.That(header.RootElement.GetProperty("alg").GetString(), Is.EqualTo("ES256"));
        Assert.That(header.RootElement.GetProperty("typ").GetString(), Is.EqualTo("JWT"));

        using var claims = JsonDocument.Parse(parts[1].DecodeFromBase64Url());
        Assert.That(claims.RootElement.GetProperty("aud").GetString(), Is.EqualTo("https://push.example.net:8443"));
        Assert.That(claims.RootElement.GetProperty("sub").GetString(), Is.EqualTo("mailto:ops@example.com"));
        var exp = DateTimeOffset.FromUnixTimeSeconds(claims.RootElement.GetProperty("exp").GetInt64());
        Assert.That(exp, Is.EqualTo(DateTimeOffset.UtcNow.AddHours(1)).Within(TimeSpan.FromMinutes(1)));

        Assert.That(Verify(keys.PublicKey, $"{parts[0]}.{parts[1]}", parts[2]), Is.True);
    }

    [Test]
    public void GenerateJwt_EscapesSubjectInJson()
    {
        var keys = VapidKeys.Generate("mailto:\"odd\\name\"@example.com");

        var claims = keys.GenerateJwt("https://push.example.net").Split('.')[1].DecodeFromBase64Url();

        using var doc = JsonDocument.Parse(claims);
        Assert.That(doc.RootElement.GetProperty("sub").GetString(), Is.EqualTo("mailto:\"odd\\name\"@example.com"));
    }

    [TestCase(0)]
    [TestCase(25)]
    public void GenerateJwt_RejectsExpirationOutsideRfcLimit(int hours)
    {
        var keys = VapidKeys.Generate("https://example.com");
        Assert.Throws<ArgumentOutOfRangeException>(() => keys.GenerateJwt("https://push.example.net", TimeSpan.FromHours(hours)));
    }

    [Test]
    public void Constructor_AcceptsGeneratedKeysAndNormalizesToBase64Url()
    {
        var generated = VapidKeys.Generate("mailto:a@example.com");
        var standardBase64 = Convert.ToBase64String(generated.PublicKey.DecodeFromBase64Url());

        var keys = new VapidKeys("mailto:a@example.com", standardBase64, generated.PrivateKey);

        Assert.That(keys.PublicKey, Is.EqualTo(generated.PublicKey));
    }

    [Test]
    public void Constructor_RejectsMismatchedKeyPair()
    {
        var a = VapidKeys.Generate("mailto:a@example.com");
        var b = VapidKeys.Generate("mailto:a@example.com");

        Assert.Throws<ArgumentException>(() => new VapidKeys("mailto:a@example.com", a.PublicKey, b.PrivateKey));
    }

    [TestCase("")]
    [TestCase("mailto:")]
    [TestCase("http://example.com")]
    [TestCase("example.com")]
    public void Constructor_RejectsInvalidSubject(string subject)
    {
        var k = VapidKeys.Generate("mailto:a@example.com");
        Assert.Throws<ArgumentException>(() => new VapidKeys(subject, k.PublicKey, k.PrivateKey));
    }

    [TestCase("not base64!!", "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")]
    [TestCase("BBBB", "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")]
    [TestCase("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8", "AAAA")]
    public void Constructor_RejectsMalformedKeys(string publicKey, string privateKey)
    {
        Assert.Throws<ArgumentException>(() => new VapidKeys("mailto:a@example.com", publicKey, privateKey));
    }

    private static bool Verify(string publicKey, string signingInput, string signature)
    {
        var q = publicKey.DecodeFromBase64Url();
        using var ecdsa = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = q[1..33], Y = q[33..65] }
        });
        return ecdsa.VerifyData(Encoding.ASCII.GetBytes(signingInput), signature.DecodeFromBase64Url(), HashAlgorithmName.SHA256);
    }
}
