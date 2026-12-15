using System;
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

    /// <summary>Creates a service with its own <see cref="HttpClient"/>. Create one instance and reuse it.</summary>
    public WebPushService(VapidKeys vapidKeys)
        : this(vapidKeys, new HttpClient(), ownsHttpClient: true)
    {
    }

    /// <summary>Creates a service that sends through the given <see cref="HttpClient"/>,
    /// e.g. one from IHttpClientFactory. The client is not disposed by this service.</summary>
    public WebPushService(VapidKeys vapidKeys, HttpClient httpClient)
        : this(vapidKeys, httpClient, ownsHttpClient: false)
    {
    }

    private WebPushService(VapidKeys vapidKeys, HttpClient httpClient, bool ownsHttpClient)
    {
        _vapidKeys = vapidKeys ?? throw new ArgumentNullException(nameof(vapidKeys));
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _ownsHttpClient = ownsHttpClient;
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
        var jwt = _vapidKeys.GenerateJwt(audience, options.VapidTokenLifetime);
        request.Headers.TryAddWithoutValidation("Authorization", $"vapid t={jwt}, k={_vapidKeys.PublicKey}");

        return request;
    }

    public async Task<HttpResponseMessage> SendAsync(
        WebPushSubscription subscription,
        string? payload,
        WebPushOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        using var request = CreateRequest(subscription, payload, options);
        return await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
            _httpClient.Dispose();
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
