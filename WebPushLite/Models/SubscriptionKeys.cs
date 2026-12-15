using System;
using WebPushLite.Utils;

namespace WebPushLite.Models;

/// <summary>A subscription's decoded encryption keys (RFC 8291): the user agent's public key and the auth secret.</summary>
internal sealed class SubscriptionKeys
{
    private const int AuthSecretLength = 16;

    /// <summary>The "p256dh" key.</summary>
    public P256PublicKey UserAgentPublicKey { get; }

    /// <summary>The 16-byte "auth" secret.</summary>
    public byte[] AuthSecret { get; }

    private SubscriptionKeys(P256PublicKey userAgentPublicKey, byte[] authSecret)
    {
        UserAgentPublicKey = userAgentPublicKey;
        AuthSecret = authSecret;
    }

    /// <param name="p256dh">The subscription's "p256dh" key, base64url.</param>
    /// <param name="auth">The subscription's "auth" secret, base64url.</param>
    public static SubscriptionKeys Parse(string? p256dh, string? auth)
    {
        var userAgentPublicKey = P256PublicKey.Parse(p256dh, nameof(p256dh), "Subscription 'p256dh' key");

        var authSecret = auth.DecodeBase64UrlArgument(nameof(auth), "Subscription 'auth' secret");
        if (authSecret.Length != AuthSecretLength)
            throw new ArgumentException($"Subscription 'auth' secret must be {AuthSecretLength} bytes.", nameof(auth));

        return new SubscriptionKeys(userAgentPublicKey, authSecret);
    }
}
