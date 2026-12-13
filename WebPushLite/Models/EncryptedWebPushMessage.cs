namespace WebPushLite.Models;

internal sealed class EncryptedWebPushMessage
{
    /// <summary>Value for the Content-Encoding header ("aes128gcm").</summary>
    public string ContentEncoding { get; }

    /// <summary>Complete request body: aes128gcm header followed by the encrypted record.</summary>
    public byte[] Body { get; }

    /// <summary>The application server's ephemeral public key (also embedded in <see cref="Body"/>).</summary>
    public byte[] ServerPublicKey { get; }

    /// <summary>The random salt (also embedded in <see cref="Body"/>).</summary>
    public byte[] Salt { get; }

    public EncryptedWebPushMessage(string contentEncoding, byte[] body, byte[] serverPublicKey, byte[] salt)
    {
        ContentEncoding = contentEncoding;
        Body = body;
        ServerPublicKey = serverPublicKey;
        Salt = salt;
    }
}
