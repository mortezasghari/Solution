using System.Text.Json;
using SshAuth.Agent;
using SshAuth.Contracts;
using SshAuth.Core.Protocol;
using SshAuth.Server.Tls;

namespace SshAuth.Server.Identity;

/// <summary><c>POST /.well-known/sshpoc/host-proof</c> (protocol.md §4). Needs no authentication.</summary>
internal static class HostProofEndpoint
{
    public static void Map(WebApplication app) => app.MapPost(HostProof.Path, HandleAsync);

    private static async Task<IResult> HandleAsync(HttpContext context, ServerHostKey hostKey, ServerCertificateInfo certificate, AuthorityPolicy authorities, CancellationToken cancellationToken)
    {
        HostProofRequest? request;
        try
        {
            request = await context.Request.ReadFromJsonAsync(ContractsJsonContext.Default.HostProofRequest, cancellationToken);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return Error(StatusCodes.Status400BadRequest, "body must be JSON: {\"challenge\": \"<base64url, 32 bytes>\"}");
        }

        if (!HostProof.IsValidChallenge(request?.Challenge))
        {
            return Error(StatusCodes.Status400BadRequest, "challenge must be exactly 32 bytes, base64url without padding");
        }

        if (!Authority.TryParseHostHeader(context.Request.Host.Value, out var authority) || !authorities.IsAllowed(authority))
        {
            return Error(StatusCodes.Status421MisdirectedRequest, "this server doesn't vouch for that host name");
        }

        var message = HostProof.BuildMessage(authority, request!.Challenge, certificate.Sha256Base64);
        var signature = await hostKey.Signer.SignSshSigAsync(HostProof.Namespace, message, cancellationToken: cancellationToken);

        return Results.Json(
            new HostProofResponse(hostKey.PublicKey.ToText(), Convert.ToBase64String(signature.ToBlob()), certificate.Sha256Base64),
            ContractsJsonContext.Default.HostProofResponse);
    }

    private static IResult Error(int status, string error) =>
        Results.Json(new ErrorResponse(error), ContractsJsonContext.Default.ErrorResponse, statusCode: status);
}
