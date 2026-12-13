using System;

namespace WebPushLite.Models;

/// <summary>A browser push subscription, as returned by <c>PushSubscription.toJSON()</c>.</summary>
public sealed class WebPushSubscription
{
    /// <summary>The push service URL to POST messages to.</summary>
    public string Endpoint { get; }

    /// <summary>The "p256dh" key (base64url).</summary>
    public string P256DH { get; }

    /// <summary>The "auth" secret (base64url).</summary>
    public string Auth { get; }

    public WebPushSubscription(string endpoint, string p256dh, string auth)
    {
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            throw new ArgumentException("Endpoint must be an absolute http(s) URL.", nameof(endpoint));

        if (string.IsNullOrEmpty(p256dh))
            throw new ArgumentException("'p256dh' encryption key is required.", nameof(p256dh));

        if (string.IsNullOrEmpty(auth))
            throw new ArgumentException("'auth' secret is required.", nameof(auth));

        Endpoint = endpoint;
        P256DH = p256dh;
        Auth = auth;
    }
}
