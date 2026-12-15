namespace WebPushLite.Models;

internal sealed class EncryptedWebPushMessage
{
    /// <summary>Value for the Content-Encoding header ("aes128gcm").</summary>
    public string ContentEncoding { get; }

    /// <summary>Complete request body: aes128gcm header followed by the encrypted record.</summary>
    public byte[] Body { get; }

    public EncryptedWebPushMessage(string contentEncoding, byte[] body)
    {
        ContentEncoding = contentEncoding;
        Body = body;
    }
}
