using System.Security.Cryptography;
using System.Text;
using WebPushLite.Utils;

namespace WebPushLite.Tests;

public class WebPushEncryptorTests
{
    // RFC 8291 Appendix A
    private const string Plaintext = "When I grow up, I want to be a watermelon";
    private const string AsPublic = "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8";
    private const string AsPrivate = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";
    private const string AuthSecret = "BTBZMqHH6r4Tts7J_aSIgg";
    private const string UaPublic = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
    private const string Salt = "DGv6ra1nlYgDCS1FRnbzlw";
    private const string ExpectedMessage =
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN";

    [Test]
    public void Encrypt_MatchesRfc8291AppendixA()
    {
        var asPublic = AsPublic.DecodeFromBase64Url();
        using var server = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = asPublic[1..33], Y = asPublic[33..65] },
            D = AsPrivate.DecodeFromBase64Url()
        });

        var message = WebPushEncryptor.Encrypt(
            Encoding.UTF8.GetBytes(Plaintext), UaPublic, AuthSecret, server, Salt.DecodeFromBase64Url());

        Assert.That(message.ContentEncoding, Is.EqualTo("aes128gcm"));
        Assert.That(message.Body.EncodeToBase64Url(), Is.EqualTo(ExpectedMessage));
    }

    [TestCase("")]
    [TestCase("{ \"message\": \"test message!\" }")]
    [TestCase("Unicode: żółć ✓ 🚀")]
    public void Encrypt_RoundTripsThroughIndependentDecryption(string payload)
    {
        using var ua = TestCrypto.CreateUserAgentKey(out var p256dh);
        var auth = TestCrypto.RandomAuth(out var authBytes);

        var message = WebPushEncryptor.Encrypt(Encoding.UTF8.GetBytes(payload), p256dh, auth);

        Assert.That(Encoding.UTF8.GetString(TestCrypto.Decrypt(message.Body, ua, authBytes)), Is.EqualTo(payload));
    }

    [Test]
    public void Encrypt_UsesFreshKeyAndSaltPerMessage()
    {
        using var ua = TestCrypto.CreateUserAgentKey(out var p256dh);
        var auth = TestCrypto.RandomAuth(out _);
        var payload = Encoding.UTF8.GetBytes("same");

        var a = WebPushEncryptor.Encrypt(payload, p256dh, auth);
        var b = WebPushEncryptor.Encrypt(payload, p256dh, auth);

        Assert.That(a.Salt, Is.Not.EqualTo(b.Salt));
        Assert.That(a.ServerPublicKey, Is.Not.EqualTo(b.ServerPublicKey));
    }

    [Test]
    public void Encrypt_MaxPayloadProducesBodyOf4096Bytes()
    {
        using var ua = TestCrypto.CreateUserAgentKey(out var p256dh);
        var auth = TestCrypto.RandomAuth(out var authBytes);
        var payload = new byte[WebPushEncryptor.MaxPayloadLength];
        Random.Shared.NextBytes(payload);

        var message = WebPushEncryptor.Encrypt(payload, p256dh, auth);

        Assert.That(message.Body, Has.Length.EqualTo(4096));
        Assert.That(TestCrypto.Decrypt(message.Body, ua, authBytes), Is.EqualTo(payload));
    }

    [Test]
    public void Encrypt_RejectsPayloadOverLimit()
    {
        using var ua = TestCrypto.CreateUserAgentKey(out var p256dh);
        var auth = TestCrypto.RandomAuth(out _);

        Assert.Throws<ArgumentException>(() =>
            WebPushEncryptor.Encrypt(new byte[WebPushEncryptor.MaxPayloadLength + 1], p256dh, auth));
    }

    [TestCase("not base64!!", "BTBZMqHH6r4Tts7J_aSIgg")]
    [TestCase("BBBB", "BTBZMqHH6r4Tts7J_aSIgg")]
    [TestCase(UaPublic, "AAAA")]
    [TestCase(UaPublic, "%%%%")]
    public void Encrypt_RejectsMalformedSubscriptionKeys(string p256dh, string auth)
    {
        Assert.Throws<ArgumentException>(() => WebPushEncryptor.Encrypt([1, 2, 3], p256dh, auth));
    }
}
