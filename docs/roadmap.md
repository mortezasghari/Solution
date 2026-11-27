# Roadmap

Each phase ends in a working, tested state. See [protocol.md](protocol.md) for the wire
formats referenced as §n.

## Client definition of done (applies to every phase that touches the client)

- `dotnet test` passes on Linux, macOS and Windows.
- `dotnet publish src/SshAuth.Client -c Release -r <rid>` with `PublishAot=true`
  succeeds with **zero** trim or AOT warnings.
- The published native binary runs a smoke test (`sshpoc --version`, and from phase 4 on,
  `sshpoc whoami` against a test server).

The server isn't held to these rules (see architecture D9).

---

## Phase 0: Scaffold

- [x] Projects as in [architecture.md § Solution layout](architecture.md#solution-layout), added to `Solution.slnx`
- [x] `Directory.Build.props`: `net10.0`, `Nullable=enable`, `TreatWarningsAsErrors`, `ImplicitUsings`, `AnalysisLevel=latest-recommended`. `global.json` pins the 10.0 SDK band
- [x] `Directory.Packages.props` (central package management)
- [x] `IsAotCompatible=true` on `SshAuth.Core` and `SshAuth.Agent`; `PublishAot=true` and `InvariantGlobalization=true` on `SshAuth.Client`. `TreatWarningsAsErrors` also flows into the AOT compiler, so any AOT warning fails the publish
- [x] Test framework: xUnit v3 on Microsoft.Testing.Platform (required by `dotnet test` on the .NET 10 SDK; opted in through `global.json`)
- [x] Ed25519 and X25519 decision: **BouncyCastle** (see D7). `CryptoSelfTest` in Core checks every primitive, from the unit tests and from `sshpoc selftest` in the AOT binary
- [x] TLS version per platform, measured by `sshpoc probe-tls` in CI (run 46079135949): **TLS 1.3** (`TLS_AES_256_GCM_SHA384`) on linux-x64/arm64 and win-x64/arm64; **TLS 1.2** (`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`) on osx-arm64. The macOS probe ran against a server also on macOS, so it doesn't show which side capped it. That's fine either way, because the design only needs TLS 1.2 (architecture D4)
- [x] CI matrix (`.github/workflows/ci.yml`): the client is tested, AOT-published and smoke-tested on linux-x64/arm64, osx-arm64, win-x64/arm64; osx-x64 is cross-compiled and not run. The server builds and runs all tests on Linux
- [x] `.gitattributes`: `tests/vectors/** binary`, `*.sh text eol=lf`
- [x] `.gitignore`: `**/config/*_key`, `**/config/*.pfx`, `artifacts/`
- [x] Minimal server: HTTPS-only Kestrel with a self-signed ECDSA certificate created on first run (`config/tls.pfx`, mode 0600), and `GET /health` returning the certificate's SHA-256. The integration test hosts it on real Kestrel with TLS and checks that the hash matches what the client saw

**Done when:** `dotnet build` and `dotnet test` pass, and an AOT-published client
hello-world runs on all three OSes in CI.

Status: **done**. CI run 46079135949 passed on all six client targets (tests, zero-warning
AOT publish, and `selftest` in the native binary on every target except osx-x64, which is
cross-compiled only) plus the Linux server job. All crypto primitives, including
ChaCha20-Poly1305, pass on every platform. All runs used .NET 10.0.15.

---

## Phase 1: Core crypto (`SshAuth.Core`)

- [x] `SshReader` (ref struct, strict) and `SshWriter` for uint32, string, UTF-8 string and mpint. Mpints are non-negative and minimally encoded; negative values, non-minimal encodings, truncation and trailing bytes all throw `SshFormatException`
- [x] `SshPublicKey` with `Ed25519PublicKey`, `EcdsaPublicKey` (P-256/384/521) and `RsaPublicKey`: parse and serialize the blob and text form (§1.1). Equality is byte-for-byte on the blob. Key material is checked at parse time: Ed25519 and ECDSA points must be on the curve, and RSA keys must be 1024–16384 bits with an odd exponent
- [x] Fingerprint `SHA256:…` (§1.1)
- [x] Text form parser (`type base64 [comment]`), used for `known_hosts` lines and for keys submitted to `POST /account/keys`. Rejects option prefixes and a type token that doesn't match the blob
- [x] `SshSignature` blob, and per-key `Verify`: Ed25519 via BouncyCastle; ECDSA with mpint ↔ IEEE P1363 conversion (`EcdsaPublicKey.SshToP1363` / `P1363ToSsh`); RSA `rsa-sha2-256/512`, left-padding short signatures as OpenSSH does. `Verify` never throws on bad input, it returns false
- [x] `SshSig`: `BuildSignedData`, `SshSigContainer` parse/serialize, `Armor`/`Dearmor` (byte-identical to `ssh-keygen` output), and `Verify` applying the rules of §1.3 in order. It returns an `SshSigError` reason for server logs
- [x] `tests/vectors/generate.sh`: creates keys of each type with `ssh-keygen`, signs fixed messages with `ssh-keygen -Y sign -n <ns>`, and writes the outputs. The outputs are **committed**, so tests on any OS don't need `ssh-keygen`. Currently 6 keys (Ed25519, ECDSA P-256/384/521, RSA 2048/3072) × 6 messages × 3 namespaces × 2 hashes = 216 signatures, each checked with `ssh-keygen -Y verify` during generation. `VectorSet` loads them in tests and `VectorIntegrityTests` guards the data (see `tests/vectors/README.md`)
- [x] Tests (799):
  - all 216 vectors verify, and each one re-armors byte for byte
  - fingerprints match `ssh-keygen -l`
  - these all fail with the expected reason: wrong namespace, relabelled namespace or hash, tampered message, CRLF-for-LF, a different trusted key, a substituted embedded key, a flipped or truncated signature, a bad version, a bad hash name, SHA-1 `ssh-rsa`, a cross-type algorithm, malformed containers and malformed ECDSA components
  - reverse interop: signatures we produce verify with `ssh-keygen -Y verify` (skipped where `ssh-keygen` is missing)
- [x] `sshpoc selftest` also runs an SSHSIG round trip for Ed25519, ECDSA and RSA, so the SSH code is compiled and run inside the AOT binary on every CI target

**Done when:** all key types verify `ssh-keygen` signatures and reject every tampered case.

Status: **done** on linux-x64: 799/799 tests, AOT publish with zero warnings, `selftest` passes in the native binary. The other platforms are confirmed on the next CI run.

Findings:
- `ssh-keygen -O hashalg=sha256` also switches the RSA signature to `rsa-sha2-256`, so both RSA algorithms are covered by real vectors.
- OpenSSH ignores a non-empty `reserved` field and always signs an empty one. We do the same.

---

## Phase 2: Signers (`SshAuth.Agent`)

- [ ] `ISshSigner { SshPublicKey PublicKey; ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data) }`
- [ ] `SshSigSigner`: wraps an `ISshSigner` and outputs an SSHSIG container for a namespace and message
- [ ] `IAgentTransport` with `UnixSocketTransport` and `WindowsNamedPipeTransport`, selected as described in §2
- [ ] `AgentClient`: list identities and sign (§2), with the RSA SHA-512 flag
- [ ] `FileKeySigner`: unencrypted `openssh-key-v1` Ed25519 first, then ECDSA and RSA; on Unix, refuse key files readable by group or others
- [ ] `IClientPaths`: per-OS default key directory and config directory (architecture platform table)
- [ ] Tests: signatures produced by us verify with `ssh-keygen -Y verify` (an `allowed_signers` file is generated in the test). Agent tests run against a throwaway `ssh-agent -D -a <sock>` started by the test on Linux and macOS. Windows named-pipe tests are skipped unless the OpenSSH agent service is running. All tool-dependent tests skip when the tool is missing
- [ ] Client CLI skeleton (`System.CommandLine`): `sshpoc keys` lists agent identities. First AOT publish of the real client

**Done when:** `ssh-keygen` verifies our signatures from both the agent and the key file,
and `sshpoc keys` works as an AOT binary on all three OSes.

---

## Phase 3: Server identity and certificate pinning

Comes before passwords: the client must never send a password to a server it hasn't pinned.

- [ ] `SshAuth.Contracts` project: DTOs plus a source-generated `JsonSerializerContext`, shared by client and server (`IsAotCompatible=true`)
- [ ] Server host key: load `ssh_host_ed25519_key`, or generate one on first run (mode 0600), signing with the phase 2 `FileKeySigner`
- [ ] `POST /.well-known/sshpoc/host-proof` (§4)
- [ ] Client `KnownHostsStore`: TOFU prompt, match, and loud failure on a mismatch
- [ ] Client certificate pinning: after the proof, accept only the proven cert hash on every connection to that authority
- [ ] Works with the self-signed server certificate (no `dotnet dev-certs` trust needed)
- [ ] Client CLI: `sshpoc connect` runs the host proof and shows the host key fingerprint
- [ ] Tests: first connect stores the key; changed host key aborts; changed TLS cert with the same host key re-proves; changed cert with no valid proof aborts

**Done when:** the client trusts the server only through its pinned SSH host key.

---

## Phase 4: Accounts and password authentication

- [ ] Server: EF Core + SQLite `AppDbContext` with Identity tables and the first migration (D11)
- [ ] Identity setup (D10): `AddIdentityCore<AppUser>` with `SignInManager`, username and password rules, lockout, the bearer-token scheme, and Data Protection keys persisted to `config/dp-keys`
- [ ] Endpoints `/auth/register`, `/auth/login`, `/auth/refresh` (§7.1, §7.2), with the dummy-hash check for unknown users and a rate limit on register and login
- [ ] `GET /whoami` and `GET /account` for bearer requests
- [ ] Server-wide switches `AllowRegistration` and `PasswordAuthentication` (R6)
- [ ] Client: hidden password prompt and `--password-stdin`; `SessionStore` (§7.4); a `DelegatingHandler` that adds the bearer token and refreshes it; all over the phase 3 pin
- [ ] Client CLI: `register <username>`, `login <username>`, `logout`, `whoami`
- [ ] Tests: register, login and whoami round trip; duplicate username → `409`; wrong password, unknown user and a locked-out account all get the same `401`; lockout after 5 failures; refresh works; `PasswordAuthentication=false` blocks login; tokens survive a server restart

**Done when:** `sshpoc register alice && sshpoc login alice && sshpoc whoami` prints
`alice (pwd)` from the AOT binary.

---

## Phase 5: SSH keys on accounts and signed requests

- [ ] `SshKeys` table and migration; `ISshKeyStore` (lookup by fingerprint, add, remove)
- [ ] `POST /account/keys` with proof of possession (§8), `DELETE /account/keys/{fp}`, keys listed in `GET /account`
- [ ] `CanonicalRequest` builder (§3.1) in Core, shared by client and server
- [ ] `SshSigAuthenticationHandler` with the full §3.3 validation: timestamp window, `NonceCache` with insert-if-absent semantics, body hash with a buffering limit, raw target from `IHttpRequestFeature`, generic `401` with the reason logged on the server
- [ ] `Default` policy scheme that picks SshSig or Bearer by header prefix, with the same claims from both (D12)
- [ ] Client: `SshSigHandler` signs each request; method selection as in D13, remembering the last working key
- [ ] Client CLI: `account keys add [--key <fp> | --key-file <path>] [--comment]`, `account keys list`, `account keys remove <fp>`; `keys` (agent identities) shows which ones are on the account
- [ ] Tests: add a key with a password session, then `whoami` works with no session; proof made for another account, server or cert → rejected; a key already on another account → `409`; replayed request, stale ts, modified body, modified query, wrong host and wrong cert hash → all `401`; a removed key → `401` on its next request

**Done when:** after `sshpoc account keys add`, `sshpoc logout && sshpoc whoami` prints
`alice (sshkey SHA256:…)`.

---

## Phase 6: Managing sign-in methods

- [ ] `POST /account/password/disable` and `/enable`, behind the `SshKeyOnly` policy (R3)
- [ ] `POST /account/password` (change) with the current password
- [ ] R4: removing the last key while password login is disabled → `409`
- [ ] R5: disabling or changing the password rotates the security stamp; bearer requests check it (§7.3) and refresh rejects stale stamps
- [ ] Client CLI: `account password disable|enable|change`; `account` shows the account's state, like `sshd -T` for one user
- [ ] Tests: disable through a bearer session → `403`; disable through a signed request → `204`, after which login → `401` and the old access and refresh tokens → `401`; last-key removal blocked while disabled; enable again → login works

**Done when:** the full lifecycle in [architecture.md § Account lifecycle](architecture.md#account-lifecycle)
runs end to end from the AOT client.

---

## Phase 7: Two-way hub

- [ ] SignalR hub at `/hub`, `[Authorize]` through the `Default` policy scheme (both methods), with the methods in §5
- [ ] Client `HubConnection`: WebSockets only, `SkipNegotiation`, authenticated upgrade, cert pin, JSON hub protocol with the source-generated context (no MessagePack)
- [ ] Automatic reconnect that authenticates again on each attempt
- [ ] `ConnectionRegistry` and the R5 aborts: key removed, password disabled or changed
- [ ] Client CLI: `chat` (interactive broadcast), `ticks <n>`, `upload <file>`
- [ ] Tests: unauthenticated upgrade rejected; reused upgrade signature rejected; removing a key ends its live connection; disabling the password ends the account's password-authenticated connections

**Done when:** one client on a key and one on a password chat through the hub, and
revoking each one's method disconnects it.

---

## Phase 8 (optional): Hub end-to-end encryption

- [ ] Handshake messages and transcript (§6); only for SSH-key connections
- [ ] HKDF key schedule and AEAD framing with strict sequence numbers; ChaCha20-Poly1305 or AES-256-GCM negotiated inside the signed transcript
- [ ] `chat --e2e` mode
- [ ] Tests: tampered frame, reordered frame, replayed frame and wrong transcript signature all close the connection

**Done when:** hub payloads are opaque even to code that can read the plaintext WebSocket frames inside TLS.

---

## Phase 9 (ideas, unscheduled)

- Register with a key and no password at all (SSH-only accounts from the start)
- Admin role: list accounts, lock accounts, set server-wide switches at runtime
- Import an `authorized_keys` file into an account
- OpenSSH user certificates: trust a CA key instead of each user key
- Per-key options (`from=` source address limits, expiry dates)
- TOTP two-factor for password logins (Identity supports it)
- FIDO keys (`sk-ssh-ed25519@openssh.com`), which have different signed data and need a touch per signature
- Alignment with RFC 9421 HTTP Message Signatures
- In-band challenge-response hub auth as an alternative to the authenticated upgrade (comparison)
- Signature verification cache or a short-lived session token to compare performance against per-request signing
- Server AOT (`CreateSlimBuilder`, source-generated JSON, no strongly typed hubs) and server CI on macOS and Windows
- Pageant support on Windows (its own named pipe or `WM_COPYDATA` protocol)
