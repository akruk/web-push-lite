# web-push-lite

**web-push-lite** is a minimal, dependency-free .NET library for sending [Web Push](https://web.dev/articles/push-notifications-overview) notifications from a server to browsers.

- Message encryption per [RFC 8291](https://www.rfc-editor.org/rfc/rfc8291) (`aes128gcm`), verified against the RFC's test vector
- VAPID authentication per [RFC 8292](https://www.rfc-editor.org/rfc/rfc8292)
- Uses the standard message format that current push services (FCM, Mozilla, Apple, Microsoft) accept
- Targets .NET Standard 2.1, no third-party dependencies

## Installation

    dotnet add package web-push-lite

## Usage

### 1. Create VAPID keys (once)

```csharp
var keys = VapidKeys.Generate("mailto:you@example.com");
Console.WriteLine(keys.PublicKey);   // give this to the browser as applicationServerKey
Console.WriteLine(keys.PrivateKey);  // store it secretly
```

Keep the same key pair from then on: existing subscriptions are bound to the public key.

### 2. Send a notification

```csharp
using WebPushLite;
using WebPushLite.Models;

var vapidKeys = new VapidKeys("mailto:you@example.com", "<VAPID_PUBLIC_KEY>", "<VAPID_PRIVATE_KEY>");

// Create once and reuse; or pass an HttpClient (e.g. from IHttpClientFactory):
//   new WebPushService(vapidKeys, httpClient)
using var webPushService = new WebPushService(vapidKeys);

// Values from the browser's PushSubscription.toJSON()
var subscription = new WebPushSubscription(
    "<SUBSCRIPTION_ENDPOINT>",
    "<P256DH_KEY>",
    "<AUTH_SECRET>");

var payload = JsonSerializer.Serialize(new { title = "Hello", body = "Test message from web-push-lite!" });

using HttpResponseMessage response = await webPushService.SendAsync(subscription, payload);

if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone)
{
    // The subscription has expired or the user unsubscribed: delete it.
}
```

The payload is UTF-8 text of at most 3993 bytes. Pass `null` to send a push without data.

### Options

```csharp
await webPushService.SendAsync(subscription, payload, new WebPushOptions
{
    TimeToLive = TimeSpan.FromHours(1),  // default: 4 weeks; zero = deliver now or drop
    Urgency = WebPushUrgency.High,       // VeryLow, Low, Normal, High
    Topic = "order-42"                   // replaces an undelivered message with the same topic
}, cancellationToken);
```

`CreateRequest(...)` builds the same `HttpRequestMessage` without sending it, if you want to send it yourself.

## Upgrading from 1.x

- Messages are encrypted with `aes128gcm` instead of the legacy `aesgcm` draft format, and
  authenticated with `Authorization: vapid t=..., k=...` instead of `WebPush` + `Crypto-Key`.
  Apple's push service only supports this format.
- `SendAsync`/`CreateRequest` accept optional `WebPushOptions` and a `CancellationToken`;
  a `null` payload is now allowed.
- The VAPID subject must be a `mailto:` address or an `https:` URL (RFC 8292).
- `VapidKeys` checks that the public and private key belong together.
- `WebPushService` reuses the VAPID token for each push service origin, as RFC 8292 recommends,
  and signs a new one once half of its lifetime (12 hours by default) has passed, or after
  `SendAsync` gets a 403 response.
