using System.Net;
using System.Text;
using System.Text.Json;
using WebPushLite.Models;
using WebPushLite.Utils;

namespace WebPushLite.Tests;

public class WebPushServiceTests
{
    private static readonly VapidKeys Keys = VapidKeys.Generate("mailto:ops@example.com");

    [Test]
    public async Task CreateRequest_BuildsEncryptedVapidRequest()
    {
        using var ua = TestCrypto.CreateUserAgentKey(out var p256dh);
        var auth = TestCrypto.RandomAuth(out var authBytes);
        var subscription = new WebPushSubscription("https://push.example.net:8443/send/abc", p256dh, auth);
        using var service = new WebPushService(Keys);

        using var request = service.CreateRequest(subscription, "hello");

        Assert.That(request.Method, Is.EqualTo(HttpMethod.Post));
        Assert.That(request.RequestUri, Is.EqualTo(new Uri("https://push.example.net:8443/send/abc")));
        Assert.That(request.Headers.GetValues("TTL").Single(), Is.EqualTo("2419200"));
        Assert.That(request.Headers.Contains("Urgency"), Is.False);
        Assert.That(request.Headers.Contains("Crypto-Key"), Is.False);
        Assert.That(request.Headers.Contains("Encryption"), Is.False);
        Assert.That(request.Content!.Headers.ContentEncoding.Single(), Is.EqualTo("aes128gcm"));
        Assert.That(request.Content.Headers.ContentType!.MediaType, Is.EqualTo("application/octet-stream"));

        var authorization = request.Headers.GetValues("Authorization").Single();
        Assert.That(authorization, Does.Match("^vapid t=[^,]+, k=" + Keys.PublicKey + "$"));
        var jwt = authorization["vapid t=".Length..authorization.IndexOf(',')];
        using var claims = JsonDocument.Parse(jwt.Split('.')[1].DecodeFromBase64Url());
        Assert.That(claims.RootElement.GetProperty("aud").GetString(), Is.EqualTo("https://push.example.net:8443"));

        var body = await request.Content.ReadAsByteArrayAsync();
        Assert.That(Encoding.UTF8.GetString(TestCrypto.Decrypt(body, ua, authBytes)), Is.EqualTo("hello"));
    }

    [Test]
    public void CreateRequest_AudienceOmitsDefaultPort()
    {
        using var service = new WebPushService(Keys);
        using var request = service.CreateRequest(Subscription("https://fcm.googleapis.com/fcm/send/xyz"), "x");

        var authorization = request.Headers.GetValues("Authorization").Single();
        var jwt = authorization["vapid t=".Length..authorization.IndexOf(',')];
        using var claims = JsonDocument.Parse(jwt.Split('.')[1].DecodeFromBase64Url());
        Assert.That(claims.RootElement.GetProperty("aud").GetString(), Is.EqualTo("https://fcm.googleapis.com"));
    }

    [Test]
    public void CreateRequest_NullPayloadSendsNoBody()
    {
        using var service = new WebPushService(Keys);
        using var request = service.CreateRequest(Subscription(), null);

        Assert.That(request.Content, Is.Null);
        Assert.That(request.Headers.Contains("Authorization"), Is.True);
    }

    [Test]
    public void CreateRequest_AppliesOptions()
    {
        using var service = new WebPushService(Keys);
        var options = new WebPushOptions
        {
            TimeToLive = TimeSpan.FromMinutes(5),
            Urgency = WebPushUrgency.VeryLow,
            Topic = "order-42_status"
        };

        using var request = service.CreateRequest(Subscription(), "x", options);

        Assert.That(request.Headers.GetValues("TTL").Single(), Is.EqualTo("300"));
        Assert.That(request.Headers.GetValues("Urgency").Single(), Is.EqualTo("very-low"));
        Assert.That(request.Headers.GetValues("Topic").Single(), Is.EqualTo("order-42_status"));
    }

    [TestCase("")]
    [TestCase("has space")]
    [TestCase("this-topic-is-much-too-long-for-the-push-service")]
    public void CreateRequest_RejectsInvalidTopic(string topic)
    {
        using var service = new WebPushService(Keys);
        Assert.Throws<ArgumentException>(() => service.CreateRequest(Subscription(), "x", new WebPushOptions { Topic = topic }));
    }

    [Test]
    public void CreateRequest_RejectsOversizedPayload()
    {
        using var service = new WebPushService(Keys);
        Assert.Throws<ArgumentException>(() => service.CreateRequest(Subscription(), new string('a', 3994)));
    }

    [Test]
    public async Task SendAsync_UsesInjectedClientAndDoesNotDisposeIt()
    {
        var handler = new RecordingHandler(HttpStatusCode.Created);
        using var client = new HttpClient(handler);

        using (var service = new WebPushService(Keys, client))
        {
            using var response = await service.SendAsync(Subscription(), "x");
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Created));
        }

        Assert.That(handler.Requests, Is.EqualTo(1));
        Assert.DoesNotThrowAsync(() => client.GetAsync("https://push.example.net/"));
    }

    [Test]
    public void SendAsync_HonoursCancellation()
    {
        using var client = new HttpClient(new RecordingHandler(HttpStatusCode.Created));
        using var service = new WebPushService(Keys, client);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.ThrowsAsync<TaskCanceledException>(() => service.SendAsync(Subscription(), "x", cancellationToken: cts.Token));
    }

    [Test]
    public void CreateRequest_ReusesVapidTokenForSameOrigin()
    {
        var now = DateTimeOffset.UtcNow;
        using var service = new WebPushService(Keys, new HttpClient(), () => now);

        var first = Authorization(service, "https://push.example.net/send/a");
        var second = Authorization(service, "https://push.example.net/send/b");
        var otherOrigin = Authorization(service, "https://other.example.net/send/a");

        Assert.That(second, Is.EqualTo(first));
        Assert.That(otherOrigin, Is.Not.EqualTo(first));
    }

    [Test]
    public void CreateRequest_RefreshesVapidTokenAfterHalfItsLifetime()
    {
        var now = DateTimeOffset.UtcNow;
        using var service = new WebPushService(Keys, new HttpClient(), () => now);
        var options = new WebPushOptions { VapidTokenLifetime = TimeSpan.FromHours(2) };

        var first = Authorization(service, "https://push.example.net/send/a", options);
        now += TimeSpan.FromMinutes(59);
        Assert.That(Authorization(service, "https://push.example.net/send/a", options), Is.EqualTo(first));

        now += TimeSpan.FromMinutes(1);
        var refreshed = Authorization(service, "https://push.example.net/send/a", options);
        Assert.That(refreshed, Is.Not.EqualTo(first));

        var jwt = refreshed["vapid t=".Length..refreshed.IndexOf(',')];
        using var claims = JsonDocument.Parse(jwt.Split('.')[1].DecodeFromBase64Url());
        Assert.That(claims.RootElement.GetProperty("exp").GetInt64(), Is.EqualTo(now.AddHours(2).ToUnixTimeSeconds()));
    }

    [Test]
    public void CreateRequest_CachesVapidTokenPerLifetime()
    {
        var now = DateTimeOffset.UtcNow;
        using var service = new WebPushService(Keys, new HttpClient(), () => now);

        var defaultLifetime = Authorization(service, "https://push.example.net/send/a");
        var shortLifetime = Authorization(service, "https://push.example.net/send/a",
            new WebPushOptions { VapidTokenLifetime = TimeSpan.FromHours(1) });

        Assert.That(shortLifetime, Is.Not.EqualTo(defaultLifetime));
    }

    [Test]
    public async Task SendAsync_ForbiddenResponseDiscardsCachedVapidToken()
    {
        var handler = new RecordingHandler(HttpStatusCode.Forbidden);
        using var client = new HttpClient(handler);
        var now = DateTimeOffset.UtcNow;
        using var service = new WebPushService(Keys, client, () => now);

        using (await service.SendAsync(Subscription("https://push.example.net/send/a"), "x")) { }
        using (await service.SendAsync(Subscription("https://push.example.net/send/a"), "x")) { }

        Assert.That(handler.Authorizations, Has.Count.EqualTo(2));
        Assert.That(handler.Authorizations[1], Is.Not.EqualTo(handler.Authorizations[0]));
    }

    [Test]
    public async Task SendAsync_SuccessfulResponseKeepsCachedVapidToken()
    {
        var handler = new RecordingHandler(HttpStatusCode.Created);
        using var client = new HttpClient(handler);
        var now = DateTimeOffset.UtcNow;
        using var service = new WebPushService(Keys, client, () => now);

        using (await service.SendAsync(Subscription("https://push.example.net/send/a"), "x")) { }
        using (await service.SendAsync(Subscription("https://push.example.net/send/b"), "x")) { }

        Assert.That(handler.Authorizations[1], Is.EqualTo(handler.Authorizations[0]));
    }

    [Test]
    public void CreateRequest_RejectsInvalidVapidLifetimeEvenAfterCaching()
    {
        using var service = new WebPushService(Keys);
        Authorization(service, "https://push.example.net/send/a");

        Assert.Throws<ArgumentOutOfRangeException>(() => service.CreateRequest(Subscription(), "x",
            new WebPushOptions { VapidTokenLifetime = TimeSpan.FromHours(25) }));
    }

    [TestCase("not a url")]
    [TestCase("ftp://push.example.net/x")]
    public void Subscription_RejectsInvalidEndpoint(string endpoint)
    {
        Assert.Throws<ArgumentException>(() => new WebPushSubscription(endpoint, "p", "a"));
    }

    [Test]
    public void Subscription_RejectsMalformedKeysAtConstruction()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            new WebPushSubscription("https://push.example.net/send/abc", "BBBB", "BTBZMqHH6r4Tts7J_aSIgg"));
        Assert.That(ex!.ParamName, Is.EqualTo("p256dh"));
    }

    private static string Authorization(WebPushService service, string endpoint, WebPushOptions? options = null)
    {
        using var request = service.CreateRequest(Subscription(endpoint), null, options);
        return request.Headers.GetValues("Authorization").Single();
    }

    private static WebPushSubscription Subscription(string endpoint = "https://push.example.net/send/abc")
    {
        using var ua = TestCrypto.CreateUserAgentKey(out var p256dh);
        return new WebPushSubscription(endpoint, p256dh, TestCrypto.RandomAuth(out _));
    }

    private sealed class RecordingHandler(HttpStatusCode status) : HttpMessageHandler
    {
        public int Requests { get; private set; }
        public List<string> Authorizations { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Requests++;
            if (request.Headers.TryGetValues("Authorization", out var authorization))
                Authorizations.Add(authorization.Single());
            return Task.FromResult(new HttpResponseMessage(status));
        }
    }
}
