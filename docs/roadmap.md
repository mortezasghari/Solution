# Roadmap

Each phase ends in a working, tested state. See [protocol.md](protocol.md) for the wire
formats referenced as §n.

## Client definition of done (applies to every phase that touches the client)

- `dotnet test` passes on Linux, macOS and Windows.
- `dotnet publish src/SshAuth.Client -c Release -r <rid>` with `PublishAot=true`
  succeeds with **zero** trim or AOT warnings.
- The published native binary runs a smoke test (`sshpoc --version`, and from phase 3 on,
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
- [ ] Check which TLS version the client negotiates on macOS. `sshpoc probe-tls` exists and CI runs it on every OS; read the result from the first CI run. On Linux it's TLS 1.3 (`TLS_AES_256_GCM_SHA384`)
- [x] CI matrix (`.github/workflows/ci.yml`): the client is tested, AOT-published and smoke-tested on linux-x64/arm64, osx-arm64, win-x64/arm64; osx-x64 is cross-compiled and not run. The server builds and runs all tests on Linux
- [x] `.gitattributes`: `tests/vectors/** binary`, `*.sh text eol=lf`
- [x] `.gitignore`: `**/config/*_key`, `**/config/*.pfx`, `artifacts/`
- [x] Minimal server: HTTPS-only Kestrel with a self-signed ECDSA certificate created on first run (`config/tls.pfx`, mode 0600), and `GET /health` returning the certificate's SHA-256. The integration test hosts it on real Kestrel with TLS and checks that the hash matches what the client saw

**Done when:** `dotnet build` and `dotnet test` pass, and an AOT-published client
hello-world runs on all three OSes in CI.

Status: done locally on linux-x64 (4/4 tests, zero AOT warnings, 6.7 MB binary). macOS
and Windows are waiting for the first CI run.

---

## Phase 1: Core crypto (`SshAuth.Core`)

- [ ] `SshWireReader` / `SshWireWriter` (uint32, string, mpint, byte[])
- [ ] `SshPublicKey`: parse and serialize the blob and text form for Ed25519, ECDSA P-256/384/521 and RSA (§1.1)
- [ ] Fingerprint `SHA256:…` (§1.1)
- [ ] `AuthorizedKeysParser`: `type base64 comment`. Reject lines with options for now
- [ ] `SshSignature`: parse and verify the signature blob per key type (§1.2), with ECDSA DER/P1363 conversion
- [ ] `SshSig`: build the signed data, parse and serialize the container, verify with the rules in §1.3
- [ ] `tests/vectors/generate.sh`: creates keys of each type with `ssh-keygen`, signs fixed messages with `ssh-keygen -Y sign -n <ns>`, and writes the outputs. The outputs are **committed**, so tests on any OS don't need `ssh-keygen`
- [ ] Tests: every vector verifies; wrong namespace, wrong key, flipped byte, SHA-1 RSA and a substituted embedded key all fail; fingerprints match `ssh-keygen -lf`

**Done when:** all key types verify `ssh-keygen` signatures and reject every tampered case.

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

## Phase 3: Signed REST requests

- [ ] `CanonicalRequest` builder (§3.1) in Core, shared by client and server
- [ ] Server: `AuthorizedKeysStore` (loads the file, exposes lookup by fingerprint)
- [ ] Server: `SshSigAuthenticationHandler`, steps 1, 2, 6 and 7 of §3.3
- [ ] Server endpoints: `GET /whoami` (returns the principal's claims), `POST /echo`
- [ ] Client: `SshSigHandler : DelegatingHandler` that signs each outgoing request (§3.2)
- [ ] Client CLI: `whoami`, `post <text>`. Responses are deserialized with a source-generated `JsonSerializerContext`
- [ ] Temporarily, `tls-cert-sha256` is read from the client validation callback without pinning

**Done when:** `sshpoc whoami` prints the key comment and fingerprint; an unknown key gets `401`.

---

## Phase 4: Hardening request auth

- [ ] Timestamp window (§3.3 step 3)
- [ ] `NonceCache` with insert-if-absent semantics (§3.3 step 4)
- [ ] Body hashing with a buffering limit (step 5), and the raw target from `IHttpRequestFeature`
- [ ] Generic `401` responses with server-side reason logging
- [ ] `FileSystemWatcher` reload for `authorized_keys`
- [ ] Integration tests on real Kestrel with TLS: replayed request, stale ts, modified body, modified query, wrong host, wrong cert hash, removed key → all `401`

**Done when:** every negative test fails closed and the positive path still works.

---

## Phase 5: Server identity and certificate pinning

- [ ] Server host key: load `ssh_host_ed25519_key`, or generate one on first run
- [ ] `POST /.well-known/sshpoc/host-proof` (§4)
- [ ] Client `KnownHostsStore`: TOFU prompt, match, and loud failure on a mismatch
- [ ] Client certificate pinning: after the proof, accept only the proven cert hash
- [ ] Works with the self-signed dev certificate (no `dotnet dev-certs` trust needed)
- [ ] Tests: first connect stores the key; changed host key aborts; changed TLS cert with the same host key re-proves; changed cert with no valid proof aborts

**Done when:** the client trusts the server only through its pinned SSH host key.

---

## Phase 6: Two-way hub

- [ ] SignalR hub at `/hub`, `[Authorize]`, with the methods in §5
- [ ] Client `HubConnection`: WebSockets only, `SkipNegotiation`, signed upgrade, cert pin, JSON hub protocol with the source-generated context (no MessagePack)
- [ ] Automatic reconnect that signs again on each attempt
- [ ] `ConnectionRegistry` and abort on key removal
- [ ] Client CLI: `chat` (interactive broadcast), `ticks <n>`, `upload <file>`
- [ ] Tests: unauthenticated upgrade rejected; reused upgrade signature rejected; removing a key ends its live connection within a few seconds

**Done when:** two clients with different keys chat through the hub, and revoking one disconnects it.

---

## Phase 7 (optional): Hub end-to-end encryption

- [ ] Handshake messages and transcript (§6)
- [ ] HKDF key schedule and AEAD framing with strict sequence numbers; ChaCha20-Poly1305 or AES-256-GCM negotiated inside the signed transcript
- [ ] `chat --e2e` mode
- [ ] Tests: tampered frame, reordered frame, replayed frame and wrong transcript signature all close the connection

**Done when:** hub payloads are opaque even to code that can read the plaintext WebSocket frames inside TLS.

---

## Phase 8 (ideas, unscheduled)

- OpenSSH user certificates: trust a CA key (`cert-authority` in `authorized_keys`) instead of each user key
- `authorized_keys` options (`from=`, `expiry-time=`)
- FIDO keys (`sk-ssh-ed25519@openssh.com`), which have different signed data and need a touch per signature
- Alignment with RFC 9421 HTTP Message Signatures
- In-band challenge-response hub auth as an alternative to the signed upgrade (comparison)
- Signature verification cache or a short-lived session token to compare performance against per-request signing
- Server AOT (`CreateSlimBuilder`, source-generated JSON, no strongly typed hubs) and server CI on macOS and Windows
- Pageant support on Windows (its own named pipe or `WM_COPYDATA` protocol)
