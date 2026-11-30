using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SshAuth.Contracts;

namespace SshAuth.Server.Accounts;

/// <summary>Request bodies and RFC 9457 problem responses for the account endpoints (§7).</summary>
internal static class Http
{
    public const string ProblemContentType = "application/problem+json";

    /// <summary>The body, or null when it isn't JSON of the expected shape (missing members, wrong content type, nulls).</summary>
    public static async Task<T?> ReadBodyAsync<T>(HttpContext context, JsonTypeInfo<T> type, CancellationToken cancellationToken)
        where T : class
    {
        try
        {
            return await context.Request.ReadFromJsonAsync(type, cancellationToken);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    public static IResult Problem(int status, string title, string? detail = null, IReadOnlyDictionary<string, string[]>? errors = null) =>
        Results.Json(new ProblemResponse(title, status, detail, errors), ContractsJsonContext.Default.ProblemResponse, ProblemContentType, status);

    public static IResult MalformedBody(string shape) => Problem(StatusCodes.Status400BadRequest, "Malformed request body", $"expected JSON {shape}");
}
