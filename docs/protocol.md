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
   the account's `SshKeys` rows or `known_hosts`). Never trust the embedded key on its own.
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
<authority>              canonical host:port (§4.1), always with the port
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
- Read the authority from the `Host` header, canonicalize it (§4.1) and compare it with
  the allowed authorities (§4.2).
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
2. Look up `keyid` in the `SshKeys` table (`ISshKeyStore`, architecture D11). If it's
   unknown, or the server-wide switches don't allow the account to sign in, return `401`.
3. Check `|now - ts| ≤ ClockSkew`. If outside, return `401`.
4. Check the nonce is unseen, then insert it into the cache with expiry `2 × ClockSkew`.
   If seen, return `401`.
5. Buffer and hash the body (`EnableBuffering`, up to `MaxBodyBytesForSigning`). If too
   large, return `413`.
6. Rebuild the canonical request and verify SSHSIG (§1.3). If invalid, return `401`.
7. Build the principal with the claims in architecture D12: account id, username,
   `amr=sshkey` and `ssh_key_fingerprint`.

Every failure returns `401` with `WWW-Authenticate: SshSig` and no reason in the response.
The reason is logged on the server only.

Details:
- The scheme name is matched case-insensitively (`SshSig`, `sshsig`), as for any HTTP
  authentication scheme. A request with two `Authorization` headers is malformed.
- The header is strict: exactly `keyid`, `ts`, `nonce` and `sig`, each once and quoted, in any
  order; `ts` is plain decimal digits; the nonce is 16 bytes of canonical base64url.
- A body over `MaxBodyBytesForSigning` gets `413` instead of `401`, whether or not the
  request has a `Content-Length`.
- Nonces of signed requests and of key proofs (§8) share one cache under separate prefixes.
- On success the key's `LastUsedAt` is updated, at most once a minute.

The nonce is inserted before the signature is verified so concurrent replays can't race.
The cost is that a forged request with a fresh nonce uses a cache slot, which is
acceptable for a PoC.

## 4. Server host proof (`sshpoc-host-v1`)

Lets the client authenticate the server by its SSH host key and pin the TLS certificate.
Host keys are **Ed25519 only** (`ssh_host_ed25519_key`).

```
POST /.well-known/sshpoc/host-proof
{ "challenge": "<base64url, no padding, exactly 32 random bytes>" }

200 OK
{ "hostKey": "ssh-ed25519 AAAA…", "sig": "<base64 of the binary SSHSIG>", "certSha256": "<tls-cert-sha256>" }
```

Signed message (UTF-8, `\n`-joined, no trailing newline):
```
sshpoc-host-v1
<authority>
<challenge>
<tls-cert-sha256>
```

The endpoint needs no authentication. Its responses:
- `400`: the body isn't JSON, or the challenge isn't exactly 32 bytes of canonical,
  unpadded base64url.
- `421 Misdirected Request`: the `Host` header names an authority this server doesn't
  vouch for (§4.2).

Errors have the body `{ "error": "…" }`. The returned `certSha256` is diagnostic only. The
client verifies against the hash *it* saw and uses the server's value only to explain a
mismatch.

Signing any challenge on request is safe. The signed bytes always start with the namespace
and this fixed layout, so the signature can't be reused for anything else (§1.3).

### 4.1 Authority

The authority is canonical everywhere it appears: here, in §3.1, §8, §9 and in
`known_hosts`. That way, different spellings of a server can't create a second identity:
- lowercase ASCII host (internationalized names must be given in punycode, `xn--…`)
- IPv6 in brackets, with no zone id
- **always an explicit port**, 443 when the URL has none

Examples: `https://LOCALHOST:5001/` becomes `localhost:5001`, `https://example.com/`
becomes `example.com:443`, and `https://[::1]:5001` becomes `[::1]:5001`. Different ports
are different hosts.

### 4.2 Which authorities the server signs for

`SshAuth:PublicAuthorities` lists the `host[:port]` names the host key vouches for. If it's
empty, the default is the addresses Kestrel is bound to. A `localhost` binding also covers
`127.0.0.1` and `[::1]`. A wildcard binding (`0.0.0.0`, `[::]`, `*`) names no host, so it
needs `PublicAuthorities`. The server reads the authority from the `Host` header and
canonicalizes it. If the result isn't in the list, it answers `421`.

### 4.3 Client flow

1. **Probe.** Use a dedicated connection that accepts any certificate but records its
   SHA-256. The probe allows `MaxConnectionsPerServer = 1`, and it's refused if more than
   one certificate was seen, so the hash is the one of the connection the proof travelled
   on. Only the challenge is sent.
2. **Verify.** The host key must be `ssh-ed25519`. Verify the SSHSIG with namespace
   `sshpoc-host-v1` over the message, built from the client's **own** canonical
   authority, its challenge and the hash it recorded. A relayed proof fails here: a MITM
   that forwards the challenge to the genuine server gets back a signature over the
   genuine certificate, not the MITM's.
3. **known_hosts:**
   - **missing:** show the fingerprint and ask. Without a terminal, refuse unless
     `--accept-new` is given. Then store the key (TOFU).
   - **matches:** continue.
   - **differs:** abort with OpenSSH's "REMOTE HOST IDENTIFICATION HAS CHANGED" warning.
     No flag overrides this. The fix is to edit `known_hosts`, as with SSH.
4. **Pin.** For the rest of the process, the TLS validation callback accepts **only** the
   proven certificate hash. Chain and name errors don't matter, so the self-signed
   certificate works with no OS trust changes. The pin is kept in memory only; each
   process proves again.
5. **Rotation.** If a later connection presents a different certificate, the handshake is
   refused before any request bytes are sent. The client then runs steps 1–3 again on a
   fresh probe. If the same pinned host key vouches for the new certificate, the pin is
   updated and the request is retried once. Otherwise the request fails.

`known_hosts` line: `<authority> <type> <base64(blob)> [comment]`. Comments (`#`), blank
lines and lines that can't be parsed are kept as they are. A host may have several lines,
and any of them matches.

## 5. Hub authentication

- Endpoint `/hub`, SignalR, WebSockets transport only, `SkipNegotiation = true`.
- The WebSocket upgrade (`GET /hub` + query) is authenticated like any request (§3 or §7).
  The client sets the `Authorization` header in `HttpConnectionOptions.WebSocketConfiguration`,
  which runs on each connect and reconnect. A signed upgrade therefore gets a fresh ts and
  nonce every time, and a bearer upgrade gets a refreshed token if needed.
- The certificate pin from §4 is applied through
  `ClientWebSocketOptions.RemoteCertificateValidationCallback`.
- The hub is `[Authorize]` and uses the `Default` policy scheme, so it accepts both methods.
- `ConnectionRegistry` tracks each connection by account id and, for SSH connections,
  fingerprint. It aborts connections when (R5):
  - a key is removed: connections authenticated with that key
  - password login is disabled or the password changes: the account's password-authenticated connections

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

## 6. Deferred: client↔server hub encryption (`sshpoc-e2e-v1`)

> **Deferred to roadmap ideas.** This layer protects hub traffic between client and
> *server*, so it never hid anything from the server itself. Chat content is protected
> end to end between devices by §9 instead. The design is kept here for reference.

Runs inside a hub connection that was **authenticated with an SSH key**, because the
handshake is signed with the client's key. Password-authenticated connections can't use
it. It's a SIGMA-style signed ephemeral Diffie-Hellman exchange.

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

## 7. Accounts and password authentication

JSON over HTTPS. The client sends a password only after the host proof (§4) succeeded
and the certificate is pinned; it doesn't even ask for the password before that, as ssh
checks the host key before prompting.

Every `4xx` from these endpoints is an RFC 9457 problem body,
`application/problem+json`: `{ title, status, detail?, errors? }`. `errors` maps
Identity's error codes (`PasswordTooShort`, `InvalidUserName`, …) to messages, for a
`400` from register. A body that isn't JSON of the expected shape, including a `null`
member, is `400`.

### 7.1 Endpoints

| Method and path | Auth | Body → response |
|---|---|---|
| `POST /auth/register` | none (rate-limited) | `{ username, password }` → `201 { username }` (the stored, lowercase name), or `409` if the name is taken, or `400` with Identity's validation errors. `403` when `AllowRegistration=false` |
| `POST /auth/login` | none (rate-limited) | `{ username, password }` → `200 AccessTokenResponse`, otherwise `401` |
| `POST /auth/refresh` | none | `{ refreshToken }` → `200 AccessTokenResponse`, otherwise `401`. Each refresh token works **once** |
| `GET /account` | any | → `{ id, username, passwordLoginEnabled, hasPassword, keys: [{ fingerprint, keyType, comment, createdAt, lastUsedAt }] }`. `id` is what a key proof binds to (§8) |
| `POST /account/keys` | any | `{ publicKey, comment, ts, nonce, proof }` (§8) → `201 { fingerprint, keyType, comment, createdAt, lastUsedAt }`, or `400` for an invalid proof or key, or `409` if the key belongs to some account (R2) |
| `DELETE /account/keys/{fingerprint}` | any | → `204`, or `404` if the key isn't on the caller's account, or `409` if it's the last key and password login is disabled (R4, phase 6). The fingerprint is percent-encoded: `SHA256%3A…%2F…` |
| `POST /account/password` | any | `{ currentPassword, newPassword }` → `204`. Rotates the security stamp (R5) |
| `POST /account/password/disable` | **SSH key only** (R3) | → `204`. Rotates the security stamp (R5) |
| `POST /account/password/enable` | **SSH key only** | `{ newPassword? }` → `204`. A new password is needed only if the account has none |
| `GET /whoami` | any | → `{ username, method: "sshkey" \| "pwd", fingerprint? }` |

`AccessTokenResponse` is Identity's shape:
`{ tokenType: "Bearer", accessToken, expiresIn, refreshToken }`.

"any" means either an SSH-signed request (§3) or `Authorization: Bearer <accessToken>`.

Register and login share a fixed-window rate limit per client address
(`AuthRateLimitPermits` per `AuthRateLimitWindow`, default 10 a minute). Past it they
return `429` with a problem body.

### 7.2 Login rules

`/auth/login` returns the same `401` and the same problem body for every failure: an
unknown user, a wrong password, password login disabled (for the account or server-wide),
an account without a password, or a locked-out account. The server logs the actual reason.
It:
1. Lowercases and trims the username, and looks the account up.
2. If there's no such account, `PasswordAuthentication` (server-wide) or
   `PasswordLoginEnabled` (account) is off, the account has no password, or it's locked
   out: verifies the password against a fixed dummy hash and returns `401`. The dummy
   check costs the same PBKDF2 work as a real one, so the response time doesn't show
   which case it was.
3. Otherwise calls `SignInManager.CheckPasswordSignInAsync(user, password,
   lockoutOnFailure: true)`.
4. On success, signs in with `IdentityConstants.BearerScheme`. The token carries the
   claims in architecture D12, including the security stamp.

`/auth/refresh`:
1. Unprotects the token with the bearer scheme's refresh-token protector and checks its
   expiry. An access token isn't a refresh token, and vice versa.
2. Inserts the token's SHA-256 into `UsedRefreshTokens`. If it's already there, the token
   was used before: `401`.
3. Checks the security stamp (`SignInManager.ValidateSecurityStampAsync`), so disabling or
   changing the password also kills refresh tokens. Refresh also fails while
   `PasswordAuthentication` or the account's `PasswordLoginEnabled` is off.
4. Issues a new access token and a new refresh token.

### 7.3 Bearer requests

Each bearer-authenticated request goes through a security-stamp check
(`SignInManager.ValidateSecurityStampAsync`), cached for at most 30 seconds per account.
A token issued before R5 rotated the stamp is rejected even if it hasn't expired.

### 7.4 Client session store

`<config dir>/sessions.json`, mode 0600 in a 0700 directory on Unix. Each write goes to a
temporary file that is then renamed over the old one, so the file is never half written.
Keys are canonical authorities (§4.1):
```json
{
  "localhost:5001": {
    "username": "alice",
    "refreshToken": "…",
    "lastWorkingKey": "SHA256:…"
  }
}
```
`lastWorkingKey` is the agent key that last authenticated to that server (architecture D13).
An entry may hold only `lastWorkingKey`, for an account used with SSH keys alone; `null`
members aren't written. The access token is kept in memory only. Each CLI run starts with a refresh and saves the new refresh token
before using the access token, since the old one is now spent. The client refreshes again
30 seconds before the access token expires, or once after a `401`, and retries the request
once. A refused refresh means the session is over: the client says to run `sshpoc login`.

`sshpoc logout` deletes the username and refresh token and keeps `lastWorkingKey`, which is
no secret; an entry with nothing left is removed. Logout is local only: the refresh token
isn't revoked on the server and stays usable until it expires (7 days). Two clients sharing one session file
race for the single-use refresh token, and the loser has to log in again.

## 8. Adding a key: proof of possession (`sshpoc-enroll-v1`)

`POST /account/keys` must prove the caller holds the new key's private key, so nobody can
register someone else's public key (R1). This can't be checked with §3, because the
request is usually authenticated by a password token or by a different key.

Signed message, made with the **new** key (UTF-8, `\n`-joined):
```
sshpoc-enroll-v1
<authority>
<account id>
<public key, text form "type base64">
<ts>
<nonce>
<tls-cert-sha256>
```

Request body:
```json
{ "publicKey": "ssh-ed25519 AAAA…", "comment": "laptop", "ts": 1764280000,
  "nonce": "…", "proof": "<base64 SSHSIG>" }
```

The client gets `account id` from `GET /account` first.

Server checks:
1. The caller is authenticated (either method).
2. `ts` and `nonce` follow the same window and replay-cache rules as §3.3 steps 3–4.
3. The SSHSIG verifies with namespace `sshpoc-enroll-v1` and the submitted public key,
   over the message above built with the caller's own account id. That binds the proof
   to this account, this server and this TLS certificate.
4. Only RSA keys of at least 2048 bits are accepted, and no DSA keys.
5. The fingerprint isn't on any account yet (R2). The insert relies on the unique index,
   not just on a check before it.

Responses: `201` with the added key. Every failure of checks 2 and 3 gets the same `400`
("Invalid proof of possession"), with the reason in the server log; a weak RSA key gets
`400` "Key too weak"; R2 gets `409`. The nonce is recorded before the signature is
checked, as in §3.3.

The client (`sshpoc account keys add`) asks the agent to sign this message with the new key,
so the private key never leaves the agent. The request carrying the proof is authenticated
as usual: by another key, or by the password session for the first key.

## 9. End-to-end encrypted chat (`sshpoc-chat-v1`)

1:1 chat between accounts, with every device of both accounts taking part. The server is
a directory and a mailbox and is **untrusted for content** (architecture D14–D17). The
cryptography is Signal's [X3DH](https://signal.org/docs/specifications/x3dh/) and
[Double Ratchet](https://signal.org/docs/specifications/doubleratchet/), with device
identities certified by the account's SSH keys.

Notation:
- `wire(...)` is SSH wire encoding (§1): each field is a `string`, and `uint32` where stated
- `||` is byte concatenation
- `b64` is standard base64; `b64url` is base64url without padding

### 9.1 Keys per device

Chat keys are **X25519 only**. Signing is kept apart: every chat signature is an SSHSIG
made by one of the account's SSH keys **through ssh-agent**. The client never holds a
signing private key (roadmap 2.7), and a device's X25519 keys are never used to sign.

| Key | Type | Lifetime | Private part held by |
|---|---|---|---|
| `IK`: identity key | X25519 | life of the device | that device only |
| `SPK`: signed prekey | X25519, `uint32` id | rotated every 7 days; the previous one is kept 14 days for late messages | that device |
| `OPK`: one-time prekeys | X25519, `uint32` id | used once, then deleted on the server and on the device | that device |

A device id is 16 random bytes, written as `b64url`.

### 9.2 Device certificate (`sshpoc-chat-device-v1`)

This is an SSHSIG made through the agent by **one of the account's SSH keys**, over the
following message (UTF-8, `\n`-joined). It's made once, when the device is set up.

```
sshpoc-chat-device-v1
<authority>
<account id>
<username>
<device id>
<b64 IK public, 32 bytes>
<created, unix seconds>
```

The certificate as transferred:
```json
{ "deviceId": "…", "ik": "<b64>", "created": 1764280000,
  "sshPublicKey": "ssh-ed25519 AAAA…", "sig": "<armored SSHSIG>" }
```

`username` and `account id` are both signed. That keeps a certificate from being moved to
another account and catches an account that was deleted and registered again under the
same name.

### 9.3 Prekeys

The signed prekey is an SSHSIG (namespace `sshpoc-chat-spk-v1`), made through the agent by
one of the account's SSH keys, over this message (UTF-8, `\n`-joined):
```
sshpoc-chat-spk-v1
<authority>
<account id>
<device id>
<b64 IK public>
<spk id>
<b64 SPK public>
<created, unix seconds>
```
As transferred: `{ "id": 7, "pub": "<b64>", "created": …, "sshPublicKey": "ssh-ed25519 AAAA…",
"sig": "<armored SSHSIG>" }`. Binding `IK` ties the SPK to exactly one device certificate.

The signing key doesn't have to be the one that signed the certificate. Any key of the
account will do, so removing one key doesn't strand a device that another key can re-sign.
Rotation runs only when an agent is available. Without one, the client keeps the current
SPK and warns, and peers still accept an SPK up to 30 days old.

Signal signs the SPK with the identity key itself (XEdDSA). We deliberately don't: it
would make an X25519 key into a signing key, and it would keep signing material in the
client.

One-time prekeys aren't signed, as in X3DH. A server that substitutes an OPK learns `DH4`
but none of `DH1`–`DH3`, so it still can't derive `SK`.

### 9.4 Directory endpoints

Every endpoint needs authentication (§3 or §7).
The server never sees, and never needs, any private key.

| Endpoint | Purpose |
|---|---|
| `PUT /chat/devices/{deviceId}` | Body: `{ certificate, spk, opks: [{id, pub}] }`. Registers the device, or replaces its SPK |
| `POST /chat/devices/{deviceId}/prekeys` | Body: `{ opks: [...] }`. Tops up the one-time prekeys |
| `DELETE /chat/devices/{deviceId}` | Removes the device and its mail |
| `GET /chat/users/{username}/devices` | Lists the user's devices: certificate and SPK, but no OPK |
| `POST /chat/users/{username}/bundles` | Body: `{ deviceIds: [...] }`. Returns one bundle per device, each with one OPK (if any are left) **atomically removed** from the server. Rate limited |

Server checks on `PUT /chat/devices` (rejected with `400`):
- the certificate's SSHSIG verifies over §9.2 with this server's authority and the caller's
  own account id and username
- `sshPublicKey` is currently one of the caller's account keys
- the SPK's SSHSIG verifies over §9.3, and its `sshPublicKey` is currently one of the
  caller's account keys

It also enforces `MaxDevicesPerAccount` (`409`). When an SSH key is removed, every device
it certified is removed, together with that device's mail (R7). An SPK signed by a removed
key is dropped too; that device keeps working once another key re-signs a new SPK.

### 9.5 Client verification of a device

The client checks every device it gets from the directory, including its own account's
other devices. A device that fails any check is ignored and reported to the user:
1. The certificate's SSHSIG verifies over §9.2. The client builds the message from **its
   own** authority and the username it asked for, plus the account id from the response.
2. The certificate's `sshPublicKey` passes the contact check in §9.6.
3. The SPK's SSHSIG verifies over §9.3 with the same authority, account id, device id and
   `IK`. Its `sshPublicKey` also passes §9.6. The SPK is at most 30 days old.
4. `deviceId` and `ik` match any session already held for that device id. A device id
   doesn't change keys.

### 9.6 Contact pinning: `known_contacts`

File: `<config dir>/chat/<authority>/<my username>/known_contacts`.
One line per pinned SSH key:
```
<username> <account id> <SHA256 fingerprint> [verified]
```
Comments (`#`) and blank lines are allowed.

| Situation | Result |
|---|---|
| Unknown contact | TOFU: store the current SSH key fingerprints and show them. Sending is allowed |
| A device is certified by a pinned key | OK |
| A device's certificate or SPK is signed by a key that isn't pinned (bob added a key, or the server is lying) | That device is **blocked**, and sending to bob is blocked until `sshpoc chat trust bob`, which shows the new fingerprint |
| A pinned key is no longer on the account | Its line is removed, with a notice |
| The account id changed for the username | Everything to that username is blocked until `chat trust` |

`sshpoc chat verify bob` prints bob's pinned fingerprints, to compare out of band. On
confirmation it marks them `verified`. Running `chat trust` on a contact that has
verified keys also asks for verification of the new key.

My own account is pinned the same way, under my own username, so a key the server adds to
**my** account is caught too.

### 9.7 X3DH

Alice's device A starts a session with Bob's device B, using B's verified bundle `(IK_B,
SPK_B, OPK_B?)`. A generates an ephemeral X25519 key `EK_A`.

```
DH1 = X25519(IK_A,  SPK_B)
DH2 = X25519(EK_A,  IK_B)
DH3 = X25519(EK_A,  SPK_B)
DH4 = X25519(EK_A,  OPK_B)                 # only if an OPK was handed out
SK  = HKDF-SHA256(ikm  = 0xFF×32 || DH1 || DH2 || DH3 [|| DH4],
                  salt = 0x00×32,
                  info = "sshpoc-chat-x3dh-v1", length = 32)
AD  = SHA-256(wire("sshpoc-chat-ad-v1", authority,
                   A account id, A device id, IK_A,
                   B account id, B device id, IK_B))
```

- Any DH output that is all zeros (a low-order point) aborts the exchange.
- A deletes `EK_A` once `SK` is derived.
- B deletes the OPK private key as soon as it has derived `SK` and decrypted the first
  message.
- A prekey message that names an unknown SPK or OPK id is rejected.

The first message from A to B is a **prekey message**. Its header adds `IK_A`, `EK_A`, the
SPK id and the OPK id (or none) in front of the normal ratchet header (§9.9). A keeps
sending prekey messages until B's first reply arrives.

### 9.8 Double Ratchet

The Signal specification, with these parameters:

| Function | Definition |
|---|---|
| `DH` | X25519. Alice's initial ratchet peer key is `SPK_B` |
| `KDF_RK(rk, dh)` | `HKDF-SHA256(ikm = dh, salt = rk, info = "sshpoc-chat-rk-v1", 64)` gives `(rk', ck)` |
| `KDF_CK(ck)` | `mk = HMAC-SHA256(ck, 0x01)`, `ck' = HMAC-SHA256(ck, 0x02)` |
| `ENCRYPT(mk, pt, ad)` | `HKDF-SHA256(ikm = mk, salt = 0x00×32, info = "sshpoc-chat-msg-v1", 44)` gives a 32-byte key and a 12-byte nonce, then AES-256-GCM with associated data `AD \|\| header bytes`. Each `mk` is used once, so a derived nonce is safe |
| `MAX_SKIP` | 1000 per chain. A message that needs more skipped keys is rejected |

Skipped message keys are kept for at most 30 days, and at most 2000 per session. A
message that fails to decrypt **leaves the session state unchanged**.

Sessions:
- There is one session per pair of devices (my device, peer device).
- If both sides start a session at the same time, the client keeps both for receiving and
  sends on the one that most recently decrypted a message from that device.

### 9.9 Encoding

Plaintext before padding is UTF-8 JSON:
```json
{ "id": "<uuid>", "sentAt": 1764280000123, "conversation": "<peer username>", "text": "hi" }
```
- `conversation` lets the sender's own other devices file the copy they receive.
- `text` is at most 16 KiB.
- **Padding:** append `0x80`, then `0x00` bytes up to the next multiple of 256 bytes
  (ISO/IEC 7816-4). A plaintext whose padding is malformed is rejected.

Envelope body (bytes, `b64` in JSON):
```
byte    version = 1
byte    kind    = 1 (prekey) | 2 (message)
[kind 1 only] string IK_A, string EK_A, uint32 spk id, uint32 opk id (0 = none)
string  ratchet public key
uint32  pn                     # length of the previous sending chain
uint32  n                      # message number in this chain
string  ciphertext || tag
```
The header bytes, which are everything before `ciphertext`, are covered by the AEAD's
associated data.

### 9.10 Sending and receiving

Sending uses the REST call `POST /chat/messages` or the hub method `ChatSend`, with the
same body:
```json
{ "recipient": "bob",
  "envelopes": [ { "toDevice": "…", "body": "<b64>" }, … ] }
```
- There must be **exactly** one envelope for each of bob's current devices and each of
  the sender's *other* devices. Otherwise the server answers `409` with
  `{ "missing": [...], "extra": [...] }`, and the client fixes its device set (§9.5) and
  retries.
- The server stores each envelope as `{ id, toDevice, fromAccount, fromUsername,
  fromDevice, receivedAt, body }`. It sets the `from*` fields from the authenticated caller
  and the `X-Chat-Device` header, which must name one of the caller's own devices.
- A body larger than `MaxEnvelopeBytes` gets `413`.

Receiving:
- **Live:** on the hub, the client calls `ChatAttach(deviceId)`. That must be a device of
  the caller's account, otherwise the call fails with "forbidden". The server then pushes
  `ChatEnvelope(envelope)` for new mail.
- **Offline:** `GET /chat/inbox?device=…` returns the queued envelopes and
  `opkRemaining`. `POST /chat/inbox/ack { device, ids }` deletes them.
- Envelopes that are never acked are purged after `EnvelopeTtl`.

The client processes each envelope in this order, so a crash can neither lose a message
nor apply it twice:
1. Skip it if its envelope id is in the de-duplication set, which is kept for `EnvelopeTtl`.
2. Decrypt it and remove the padding.
3. Write the new session state, the de-duplication entry and, with `--history`, the
   message, then rename the temp file into place (atomic).
4. Show the message.
5. Ack it.

Prekey upkeep:
- When `opkRemaining < 20`, upload 100 more one-time prekeys.
- When the SPK is older than 7 days, rotate it with `PUT /chat/devices/{id}`.

### 9.11 Client state

Directory: `<config dir>/chat/<authority>/<username>/`. On Unix every file has mode 0600.

| File | Content |
|---|---|
| `device.json` | device id, `IK`, current and previous SPK, unused OPK private keys. All X25519; no signing key |
| `sessions.json` | ratchet states, skipped keys, the de-duplication set |
| `known_contacts` | §9.6 |
| `history.jsonl` | only with `--history`, which is off by default |
| `.lock` | held exclusively while a client uses this device. A second process on the same device is refused, because two processes would fork the ratchet |

All writes go through a temp file and a rename. Forward secrecy depends on keys being
deleted. Deleting them from these files is done, but SSDs and journaling file systems may
keep old copies, so the deletion is only best effort. That limit is accepted for this
proof of concept.
