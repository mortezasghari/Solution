# Protocol

All multi-byte integers are big-endian. `string` means `uint32 length || bytes`, and
`mpint` is as defined in RFC 4251 §5. This is the SSH wire encoding.

## 1. SSH building blocks

### 1.1 Public key blobs (RFC 4253 / RFC 5656 / RFC 8709)

| Key type | Blob |
|---|---|
| `ssh-ed25519` | `string "ssh-ed25519"`, `string pk[32]` |
| `ecdsa-sha2-nistp256/384/521` | `string type`, `string curve ("nistp256"…)`, `string Q` (uncompressed point) |
| `ssh-rsa` | `string "ssh-rsa"`, `mpint e`, `mpint n` |

Text form (`authorized_keys`, `known_hosts`): `<type> <base64(blob)> [comment]`.

**Fingerprint:** `"SHA256:" + base64_nopad(SHA256(blob))`, the same as `ssh-keygen -lf`.

### 1.2 Signature blobs

`string algorithm`, `string signature`, where:

| Algorithm | Signature bytes |
|---|---|
| `ssh-ed25519` | 64-byte Ed25519 signature |
| `ecdsa-sha2-nistp*` | `mpint r`, `mpint s`. Convert to IEEE P1363 for .NET |
| `rsa-sha2-512` / `rsa-sha2-256` | PKCS#1 v1.5 signature. Plain `ssh-rsa` (SHA-1) is **rejected** |

### 1.3 SSHSIG (OpenSSH `PROTOCOL.sshsig`)

The data that is actually signed:
```
byte[6]  "SSHSIG"
string   namespace
string   reserved         (empty)
string   hash_algorithm   ("sha512")
string   H(message)
```

The signature container that is transmitted:
```
byte[6]  "SSHSIG"
uint32   version          (1)
string   publickey        (public key blob)
string   namespace
string   reserved
string   hash_algorithm
string   signature        (signature blob, §1.2)
```

We send the container as unarmored `base64`. `ssh-keygen` armours the same bytes between
`-----BEGIN SSH SIGNATURE-----` lines, so the test tools only need to add or strip that
wrapper.

**Verification rules:**
1. Magic, version and namespace match exactly what's expected for the purpose.
2. `hash_algorithm` is `sha256` or `sha512`.
3. The `publickey` in the container is byte-for-byte equal to the trusted key (from
   `authorized_keys` or `known_hosts`). Never trust the embedded key on its own.
4. The algorithm is allowed for the key type, with no SHA-1 RSA.
5. The signature verifies over the reconstructed signed data.

## 2. ssh-agent client (subset of draft-miller-ssh-agent)

Transport, chosen at runtime:
1. If `SSH_AUTH_SOCK` is set, use the Unix domain socket at that path (Linux, macOS, and
   Windows shells such as Git Bash).
2. Otherwise, on Windows, use the named pipe `\\.\pipe\openssh-ssh-agent` (Windows
   OpenSSH agent, 1Password, and others).
3. Otherwise, report that no agent is available.

Framing is the same on every transport: `uint32 length || byte type || payload`.

| Message | Type | Payload |
|---|---|---|
| `SSH_AGENTC_REQUEST_IDENTITIES` | 11 | none |
| `SSH_AGENT_IDENTITIES_ANSWER` | 12 | `uint32 n`, then n × (`string key_blob`, `string comment`) |
| `SSH_AGENTC_SIGN_REQUEST` | 13 | `string key_blob`, `string data`, `uint32 flags` |
| `SSH_AGENT_SIGN_RESPONSE` | 14 | `string signature_blob` |
| `SSH_AGENT_FAILURE` | 5 | none |

Flags: `SSH_AGENT_RSA_SHA2_512 = 4`, which is always set for RSA keys.
`data` is the SSHSIG signed data (§1.3).

## 3. Request signing (`sshpoc-request-v1`)

### 3.1 Canonical request

Lines joined with `\n` (always LF, never `Environment.NewLine`). There is no trailing
newline.
```
sshpoc-request-v1
<METHOD>                 uppercase, e.g. GET
<authority>              lowercase host[:port] as the client addressed it
<raw request target>     path + query exactly as sent, not decoded or normalised
<ts>                     Unix time in seconds
<nonce>                  base64url_nopad(16 random bytes)
<body-sha256>            base64_nopad(SHA256(body)); for an empty body, the hash of empty
<tls-cert-sha256>        base64_nopad(SHA256(DER of the server's leaf TLS certificate))
```

The SSHSIG `message` is the UTF-8 bytes of this string.

Server notes:
- Read the target from `IHttpRequestFeature.RawTarget`, not `Request.Path`, which is
  already decoded.
- Read the authority from the `Host` header and compare it with the configured allowed
  hosts.
- `tls-cert-sha256` is computed once at startup from the configured certificate. This
  binding breaks behind a TLS-terminating proxy, which is intended.
- A simplified form of RFC 5929 `tls-server-end-point`: always SHA-256.

### 3.2 Header

```
Authorization: SshSig keyid="SHA256:…", ts="1764280000", nonce="…", sig="<base64 SSHSIG>"
```

`keyid` is a hint for a fast lookup. Rule §1.3 (3) still applies.

### 3.3 Server validation order

1. Parse the header. If it's malformed, return `401`.
2. Look up `keyid` in the AuthorizedKeysStore. If unknown, return `401`.
3. Check `|now - ts| ≤ ClockSkew`. If outside, return `401`.
4. Check the nonce is unseen, then insert it into the cache with expiry `2 × ClockSkew`.
   If seen, return `401`.
5. Buffer and hash the body (`EnableBuffering`, up to `MaxBodyBytesForSigning`). If too
   large, return `413`.
6. Rebuild the canonical request and verify SSHSIG (§1.3). If invalid, return `401`.
7. Build the principal: `NameIdentifier` = fingerprint, `Name` = key comment,
   `ssh_key_type` = type.

Every failure returns `401` with `WWW-Authenticate: SshSig` and no reason in the response.
The reason is logged on the server only.

The nonce is inserted before the signature is verified so concurrent replays can't race.
The cost is that a forged request with a fresh nonce uses a cache slot, which is
acceptable for a PoC.

## 4. Server host proof (`sshpoc-host-v1`)

Lets the client authenticate the server by its SSH host key and pin the TLS certificate.

```
POST /.well-known/sshpoc/host-proof
{ "challenge": "<base64url 32 random bytes>" }

200 OK
{ "hostKey": "ssh-ed25519 AAAA…", "sig": "<base64 SSHSIG>" }
```

Signed message (UTF-8, `\n`-joined):
```
sshpoc-host-v1
<authority>
<challenge>
<tls-cert-sha256>
```

Client flow:
1. On the first connection to an authority, accept any certificate but record its
   SHA-256. No other request is sent yet.
2. Call host-proof and verify the signature with `hostKey`, using the recorded
   certificate hash.
3. Check the known_hosts entry for the authority:
   - **missing:** show the fingerprint, ask the user, then store it (TOFU)
   - **matches:** continue
   - **differs:** abort with a loud warning, as SSH does
4. From now on, the certificate validation callback accepts **only** the proven
   certificate hash on any connection to that authority.

known_hosts line: `<authority> <type> <base64(blob)>`.

The host-proof endpoint doesn't need authentication.

## 5. Hub authentication

- Endpoint `/hub`, SignalR, WebSockets transport only, `SkipNegotiation = true`.
- The WebSocket upgrade (`GET /hub` + query) is signed exactly as in §3. The client sets
  the header in `HttpConnectionOptions.WebSocketConfiguration`, which runs on each connect
  and reconnect, so every attempt gets a fresh ts and nonce.
- The certificate pin from §4 is applied through
  `ClientWebSocketOptions.RemoteCertificateValidationCallback`.
- The hub is `[Authorize(AuthenticationSchemes = "SshSig")]`.
- `ConnectionRegistry` maps fingerprint → set of `HubCallerContext`. When
  `authorized_keys` changes, connections whose key was removed get `Abort()`.

Hub surface for the PoC:
| Direction | Method | Purpose |
|---|---|---|
| client → server | `Echo(string)` → `string` | request/response |
| client → server | `Broadcast(string)` | server fans out `Message(from, text)` to all |
| server → client | `Ticks(int count)` → `IAsyncEnumerable<Tick>` | server streaming |
| client → server | `Upload(IAsyncEnumerable<string>)` → `int` | client streaming |

`Tick` is `record Tick(DateTimeOffset At)`. It's a reference type because the AOT SignalR
client doesn't support struct stream elements. Hub payloads use the JSON hub protocol
with source-generated `System.Text.Json` contexts on the client.

## 6. Optional: hub end-to-end encryption (`sshpoc-e2e-v1`)

Runs inside an already authenticated hub connection. It's a SIGMA-style signed ephemeral
Diffie-Hellman exchange.

```
C → S  E2eHello   { c_eph: X25519 pub, c_nonce: 32 bytes, c_aeads: [..] }
S → C  E2eReply   { s_eph: X25519 pub, s_nonce: 32 bytes, s_aeads: [..], s_sig: SSHSIG(host key, T) }
C → S  E2eFinish  { c_sig: SSHSIG(client key, T) }
```

The transcript `T` is the SHA-256 of:
```
"sshpoc-e2e-v1" || authority || tls-cert-sha256 || client key fingerprint ||
host key fingerprint || c_eph || c_nonce || c_aeads || s_eph || s_nonce || s_aeads
```

Keys:
```
ss        = X25519(eph_priv, peer_eph_pub)
k_c2s     = HKDF-SHA256(ikm=ss, salt=T, info="sshpoc c2s", 32)
k_s2c     = HKDF-SHA256(ikm=ss, salt=T, info="sshpoc s2c", 32)
```

The AEAD is ChaCha20-Poly1305 when `ChaCha20Poly1305.IsSupported` on both sides, otherwise
AES-256-GCM. Each side lists the AEADs it supports in `E2eHello` / `E2eReply`, and both
lists are part of `T` so the choice can't be downgraded.

Messages: `E2eSend(byte[] frame)`, where `frame = uint64 seq || AEAD(k, nonce =
0^4 || seq, ad = seq, plaintext)`. `seq` starts at 0 for each direction, and any frame
whose sequence number isn't exactly the next expected one is rejected and the connection
closed. Ephemeral private keys are discarded after the key derivation.
