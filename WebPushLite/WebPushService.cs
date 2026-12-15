using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Globalization;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WebPushLite.Models;

namespace WebPushLite;

public sealed class WebPushService : IWebPushService, IDisposable
{
    private readonly VapidKeys _vapidKeys;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly Func<DateTimeOffset> _clock;

    /// <summary>Upper bound on cached tokens. Audiences come from subscription endpoints, which clients
    /// control, so the cache is cleared rather than allowed to grow without limit.</summary>
    private const int MaxCachedTokens = 64;

    // RFC 8292 section 5 encourages reusing tokens: one per push service origin and lifetime.
    private readonly ConcurrentDictionary<(string Audience, TimeSpan Lifetime), CachedToken> _tokens = new();

    /// <summary>Creates a service with its own <see cref="HttpClient"/>. Create one instance and reuse it.</summary>
    public WebPushService(VapidKeys vapidKeys)
        : this(vapidKeys, new HttpClient(), ownsHttpClient: true, clock: null)
    {
    }

    /// <summary>Creates a service that sends through the given <see cref="HttpClient"/>,
    /// e.g. one from IHttpClientFactory. The client is not disposed by this service.</summary>
    public WebPushService(VapidKeys vapidKeys, HttpClient httpClient)
        : this(vapidKeys, httpClient, ownsHttpClient: false, clock: null)
    {
    }

    /// <summary>For tests: a service with a controllable clock for VAPID token caching.</summary>
    internal WebPushService(VapidKeys vapidKeys, HttpClient httpClient, Func<DateTimeOffset> clock)
        : this(vapidKeys, httpClient, ownsHttpClient: false, clock)
    {
    }

    private WebPushService(VapidKeys vapidKeys, HttpClient httpClient, bool ownsHttpClient, Func<DateTimeOffset>? clock)
    {
        _vapidKeys = vapidKeys ?? throw new ArgumentNullException(nameof(vapidKeys));
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _ownsHttpClient = ownsHttpClient;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public HttpRequestMessage CreateRequest(WebPushSubscription subscription, string? payload, WebPushOptions? options = null)
    {
        if (subscription == null)
            throw new ArgumentNullException(nameof(subscription));

        options ??= new WebPushOptions();

        var endpoint = new Uri(subscription.Endpoint);
        var request = new HttpRequestMessage(HttpMethod.Post, endpoint);

        if (options.TimeToLive < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "TimeToLive cannot be negative.");
        request.Headers.Add("TTL", ((long)options.TimeToLive.TotalSeconds).ToString(CultureInfo.InvariantCulture));

        if (options.Urgency is { } urgency)
            request.Headers.Add("Urgency", ToHeaderValue(urgency));

        if (options.Topic != null)
        {
            ValidateTopic(options.Topic);
            request.Headers.Add("Topic", options.Topic);
        }

        if (payload != null)
        {
            var encrypted = WebPushEncryptor.Encrypt(Encoding.UTF8.GetBytes(payload), subscription.Keys);

            request.Content = new ByteArrayContent(encrypted.Body);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            request.Content.Headers.ContentEncoding.Add(encrypted.ContentEncoding);
        }

        // RFC 8292: the audience is the origin of the push resource, including a non-default port.
        var audience = endpoint.GetLeftPart(UriPartial.Authority);
        request.Headers.TryAddWithoutValidation("Authorization", GetAuthorization(audience, options.VapidTokenLifetime));

        return request;
    }

    public async Task<HttpResponseMessage> SendAsync(
        WebPushSubscription subscription,
        string? payload,
        WebPushOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        using var request = CreateRequest(subscription, payload, options);
        var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);

        // RFC 8292 section 2: a push service answers 403 when it rejects the JWT. Drop the cached
        // token so the next request to that origin is signed afresh instead of failing until refresh.
        if (response.StatusCode == HttpStatusCode.Forbidden)
            EvictToken(request.Headers.TryGetValues("Authorization", out var sent) ? sent.FirstOrDefault() : null);

        return response;
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
            _httpClient.Dispose();
    }

    /// <summary>Returns a cached VAPID Authorization value for the audience, signing a new token
    /// once half of the current one's lifetime has passed, so a reused token is never close to expiry.</summary>
    private string GetAuthorization(string audience, TimeSpan? lifetimeOption)
    {
        var lifetime = lifetimeOption ?? VapidKeys.DefaultExpiration;
        var key = (audience, lifetime);
        var now = _clock();

        if (_tokens.TryGetValue(key, out var cached) && now < cached.RefreshAt)
            return cached.Authorization;

        var jwt = _vapidKeys.GenerateJwt(audience, lifetime, now);
        var authorization = $"vapid t={jwt}, k={_vapidKeys.PublicKey}";

        if (_tokens.Count >= MaxCachedTokens)
            _tokens.Clear();
        _tokens[key] = new CachedToken(authorization, now + TimeSpan.FromTicks(lifetime.Ticks / 2));

        return authorization;
    }

    private void EvictToken(string? authorization)
    {
        if (authorization == null)
            return;

        // Remove only the entry that still holds the rejected token, never a newer one.
        var tokens = (ICollection<KeyValuePair<(string Audience, TimeSpan Lifetime), CachedToken>>)_tokens;
        foreach (var entry in _tokens.Where(e => e.Value.Authorization == authorization))
            tokens.Remove(entry);
    }

    private sealed class CachedToken(string authorization, DateTimeOffset refreshAt)
    {
        public string Authorization { get; } = authorization;
        public DateTimeOffset RefreshAt { get; } = refreshAt;
    }

    private static string ToHeaderValue(WebPushUrgency urgency) => urgency switch
    {
        WebPushUrgency.VeryLow => "very-low",
        WebPushUrgency.Low => "low",
        WebPushUrgency.Normal => "normal",
        WebPushUrgency.High => "high",
        _ => throw new ArgumentOutOfRangeException(nameof(urgency))
    };

    private static void ValidateTopic(string topic)
    {
        if (topic.Length == 0 || topic.Length > 32)
            throw new ArgumentException("Topic must be 1 to 32 characters long.", nameof(topic));

        foreach (var c in topic)
        {
            var isBase64UrlChar = c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';
            if (!isBase64UrlChar)
                throw new ArgumentException("Topic may only contain base64url characters (A-Z, a-z, 0-9, '-', '_').", nameof(topic));
        }
    }
}
