using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using WebPushLite.Models;

namespace WebPushLite;

public interface IWebPushService
{
    /// <summary>Builds the encrypted, VAPID-signed request without sending it.</summary>
    /// <param name="subscription">The browser's push subscription.</param>
    /// <param name="payload">Message text (UTF-8, at most 3993 bytes), or null to send a push with no data.</param>
    /// <param name="options">Delivery options; defaults are used when null.</param>
    HttpRequestMessage CreateRequest(WebPushSubscription subscription, string? payload, WebPushOptions? options = null);

    /// <summary>Sends a push message. A 404 or 410 response means the subscription is gone and should be deleted.</summary>
    /// <param name="subscription">The browser's push subscription.</param>
    /// <param name="payload">Message text (UTF-8, at most 3993 bytes), or null to send a push with no data.</param>
    /// <param name="options">Delivery options; defaults are used when null.</param>
    /// <param name="cancellationToken">Cancels the HTTP request.</param>
    Task<HttpResponseMessage> SendAsync(
        WebPushSubscription subscription,
        string? payload,
        WebPushOptions? options = null,
        CancellationToken cancellationToken = default);
}
