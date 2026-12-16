using System;

namespace WebPushLite;

/// <summary>Per-message delivery options (RFC 8030 section 5).</summary>
public sealed class WebPushOptions
{
    /// <summary>Default TTL: four weeks.</summary>
    public static readonly TimeSpan DefaultTimeToLive = TimeSpan.FromDays(28);

    /// <summary>How long the push service should keep the message if the device is offline.
    /// Zero means deliver now or drop. Defaults to four weeks.</summary>
    public TimeSpan TimeToLive { get; set; } = DefaultTimeToLive;

    /// <summary>Delivery urgency; lower urgency saves battery. Not sent when null (the push service treats it as normal).</summary>
    public WebPushUrgency? Urgency { get; set; }

    /// <summary>Replaces a still-undelivered message with the same topic. At most 32 base64url characters.</summary>
    public string? Topic { get; set; }

    /// <summary>Lifetime of the VAPID token sent with the request; at most 24 hours. Defaults to 12 hours.
    /// The service reuses a token per push service origin and signs a new one after half its lifetime,
    /// or after <c>SendAsync</c> gets a 403 response.</summary>
    public TimeSpan? VapidTokenLifetime { get; set; }
}

/// <summary>Values of the Urgency header (RFC 8030 section 5.3).</summary>
public enum WebPushUrgency
{
    VeryLow,
    Low,
    Normal,
    High
}
