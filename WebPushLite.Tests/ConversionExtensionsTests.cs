using WebPushLite.Utils;

namespace WebPushLite.Tests;

public class ConversionExtensionsTests
{
    [TestCase(new byte[0], "")]
    [TestCase(new byte[] { 0xfb }, "-w")]
    [TestCase(new byte[] { 0xff, 0xff }, "__8")]
    [TestCase(new byte[] { 1, 2, 3 }, "AQID")]
    public void EncodeAndDecode(byte[] bytes, string base64Url)
    {
        Assert.That(bytes.EncodeToBase64Url(), Is.EqualTo(base64Url));
        Assert.That(base64Url.DecodeFromBase64Url(), Is.EqualTo(bytes));
    }

    [TestCase("__8=")]
    [TestCase("//8=")]
    [TestCase("//8")]
    public void Decode_AcceptsPaddingAndStandardBase64(string value)
    {
        Assert.That(value.DecodeFromBase64Url(), Is.EqualTo(new byte[] { 0xff, 0xff }));
    }

    [TestCase("A")]
    [TestCase("AB$D")]
    public void Decode_RejectsInvalidInput(string value)
    {
        Assert.Throws<FormatException>(() => value.DecodeFromBase64Url());
    }
}
