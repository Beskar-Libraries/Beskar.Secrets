using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace Beskar.Secrets.KeyProviders.Tests.Support;

public sealed class StubKmsHttpMessageHandler : HttpMessageHandler
{
   private readonly Func<HttpRequestMessage, string, (HttpStatusCode Status, string JsonBody)> _handler;

   public StubKmsHttpMessageHandler(Func<HttpRequestMessage, string, (HttpStatusCode Status, string JsonBody)> handler)
   {
      _handler = handler;
   }

   public int RequestCount { get; private set; }

   public string? LastAuthHeader { get; private set; }

   protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
   {
      RequestCount++;
      LastAuthHeader = request.Headers.Authorization?.ToString()
         ?? (request.Headers.TryGetValues("X-Vault-Token", out var vals) ? vals.FirstOrDefault() : null);

      var body = request.Content is not null
         ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
         : string.Empty;

      var (status, responseJson) = _handler(request, body);
      var response = new HttpResponseMessage(status)
      {
         Content = new StringContent(responseJson, Encoding.UTF8, "application/json")
      };

      response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
      return response;
   }
}
