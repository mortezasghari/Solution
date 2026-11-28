# Roadmap

Each phase ends in a working, tested state. See [protocol.md](protocol.md) for the wire
formats referenced as §n.

## How an item is proven finished

Every item has a number (**1.4**) and a **Proof:** line. An item may be ticked only when its
proof exists and passes. `RoadmapCoverageTests` enforces this on every test run:

- `` `Roadmap=1.4` `` means tests tagged `[Trait("Roadmap", "1.4")]`. Prove one item with:
  ```
  dotnet test -- --filter-trait "Roadmap=1.4"
  ```
- `CI step "Name"` means a step of that name in `.github/workflows/ci.yml`, which runs on
  every client platform.
- A ticked item whose proof names a missing tag or step fails the build. So does a test
  tag that points at an item that doesn't exist.

For unticked items, the Proof line lists the tests that must exist before ticking.

## Client definition of done (applies to every phase that touches the client)

- `dotnet test` passes on Linux, macOS and Windows.
- `dotnet publish src/SshAuth.Client -c Release -r <rid>` with `PublishAot=true`
  succeeds with **zero** trim or AOT warnings.
- The published native binary passes `sshpoc selftest --require-aot`, and from phase 4 on,
  `sshpoc whoami` against a test server.

The server isn't held to these rules (see architecture D9).

---

## Phase 0: Scaffold

- [x] **0.1** Projects as in [architecture.md § Solution layout](architecture.md#solution-layout), added to `Solution.slnx`
  Proof: `Roadmap=0.1` (the solution lists exactly the projects on disk, including the documented ones); CI step "Build"
- [x] **0.2** `Directory.Build.props`: `net10.0`, `Nullable=enable`, `TreatWarningsAsErrors`, `ImplicitUsings`, `AnalysisLevel=latest-recommended`, with no project overriding them. `global.json` pins the 10.0 SDK band and Microsoft.Testing.Platform
  Proof: `Roadmap=0.2` (the settings exist, no project overrides them, assemblies target .NET 10); CI step "Build" (zero warnings, because warnings are errors)
- [x] **0.3** `Directory.Packages.props` (central package management)
  Proof: `Roadmap=0.3` (no project pins a version; every reference has a central version)
- [x] **0.4** `IsAotCompatible=true` on `SshAuth.Core` and `SshAuth.Agent`; `PublishAot=true` and `InvariantGlobalization=true` on `SshAuth.Client`. `TreatWarningsAsErrors` also flows into the AOT compiler, so any AOT warning fails the publish
  Proof: `Roadmap=0.4` (the assemblies are stamped trimmable, the client is configured for AOT, the server isn't); CI step "Publish client (Native AOT)"; CI step "Smoke test" (`selftest --require-aot` fails unless the binary really is native)
- [x] **0.5** Test framework: xUnit v3 on Microsoft.Testing.Platform (required by `dotnet test` on the .NET 10 SDK; opted in through `global.json`)
  Proof: CI step "Core tests"; CI step "All tests"
- [x] **0.6** Ed25519 and X25519 decision: **BouncyCastle** (see D7). `CryptoSelfTest` in Core checks every primitive, from the unit tests and from `sshpoc selftest` in the AOT binary
  Proof: `Roadmap=0.6` (every primitive passes; only ChaCha20 may be unsupported); CI step "Smoke test" (the same checks inside the native binary on every platform)
- [x] **0.7** TLS version per platform, measured by `sshpoc probe-tls` in CI (run 46079135949): **TLS 1.3** (`TLS_AES_256_GCM_SHA384`) on linux-x64/arm64 and win-x64/arm64; **TLS 1.2** (`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`) on osx-arm64. The macOS probe ran against a server also on macOS, so it doesn't show which side capped it. That's fine either way, because the design only needs TLS 1.2 (architecture D4)
  Proof: CI step "TLS probe against local server (informational)" (writes the result to each job's summary)
- [x] **0.8** CI matrix (`.github/workflows/ci.yml`): the client is tested, AOT-published and smoke-tested on linux-x64/arm64, osx-arm64, win-x64/arm64; osx-x64 is cross-compiled and not run. The server builds and runs all tests on Linux
  Proof: CI step "Core tests"; CI step "Publish client (Native AOT)"; CI step "Smoke test"; CI step "All tests"
- [x] **0.9** `.gitattributes`: `tests/vectors/data/** binary` (signed bytes are never line-ending converted), the manifest kept as diffable LF text, `*.sh text eol=lf`
  Proof: `Roadmap=0.9` (CRLF, NUL and empty messages are byte-exact after checkout, including on the Windows runners)
- [x] **0.10** `.gitignore`: `**/config/*_key`, `**/config/*.pfx`, `artifacts/`
  Proof: CI step "Generated secrets are git-ignored" (after the server has created `config/tls.pfx` and the client is published, `git status` must be clean)
- [x] **0.11** Minimal server: HTTPS-only Kestrel (refuses to start with any `http://` URL or `http_ports`), a self-signed ECDSA P-256 certificate created on first run (`config/tls.pfx`, mode 0600; SAN localhost/127.0.0.1/::1, server-auth EKU, not a CA, valid for one year), and `GET /health` returning the certificate's SHA-256
  Proof: `Roadmap=0.11` (the health hash equals what the client saw over real TLS; the certificate's properties; file mode; reuse instead of replacement; every plaintext configuration refused)

**Done when:** `dotnet build` and `dotnet test` pass, and an AOT-published client
hello-world runs on all three OSes in CI.

Status: **done**. CI run 46079135949 passed on all six client targets (tests, zero-warning
AOT publish, and `selftest` in the native binary on every target except osx-x64, which is
cross-compiled only) plus the Linux server job. All crypto primitives, including
ChaCha20-Poly1305, pass on every platform. All runs used .NET 10.0.15.

---

## Phase 1: Core crypto (`SshAuth.Core`)

- [x] **1.1** `SshReader` (ref struct, strict) and `SshWriter` for uint32, string, UTF-8 string and mpint. Mpints are non-negative and minimally encoded; negative values, non-minimal encodings, truncation, oversized lengths, invalid UTF-8 and trailing bytes all throw `SshFormatException`
  Proof: `Roadmap=1.1` (RFC 4251 mpint examples, every rejection case, UTF-8 lengths counted in bytes)
- [x] **1.2** `SshPublicKey` with `Ed25519PublicKey`, `EcdsaPublicKey` (P-256/384/521) and `RsaPublicKey`: parse and serialize the blob (§1.1). Equality is byte-for-byte on the blob. Key material is checked at parse time: Ed25519 points must be on the curve and not of small order, ECDSA points must be on the curve, and RSA keys must be 1024–16384 bits with an odd exponent. Unsupported types (DSA, certificates, FIDO) are rejected
  Proof: `Roadmap=1.2` (all six `ssh-keygen` keys parse with the right type and size; keys built from .NET parameters round-trip; each invalid-blob case; Ed25519 points of order 1, 2, 4 and 8, and points off the curve)
- [x] **1.3** Fingerprint `SHA256:…` (§1.1)
  Proof: `Roadmap=1.3` (equals `ssh-keygen -l` for the committed vectors and for freshly generated keys; unpadded base64 of SHA-256(blob))
- [x] **1.4** Text form parser (`type base64 [comment]`), used for `known_hosts` lines and for keys submitted to `POST /account/keys`. Rejects option prefixes and a type token that doesn't match the blob
  Proof: `Roadmap=1.4` (round-trips `.pub` files exactly; comments with spaces or none; `TryParseText` success and failure; option prefixes, type mismatches and bad base64 rejected)
- [x] **1.5** `SshSignature` blob, and per-key `Verify`: Ed25519 via BouncyCastle; ECDSA with mpint ↔ IEEE P1363 conversion (`EcdsaPublicKey.SshToP1363` / `P1363ToSsh`) and the curve's own hash; RSA `rsa-sha2-256/512`, left-padding short signatures as OpenSSH does. `Verify` never throws on bad input, it returns false
  Proof: `Roadmap=1.5` (valid and tampered data for every key type; random garbage of many lengths never verifies or throws; disallowed algorithms; a found RSA signature with a leading zero verifies with and without that byte; oversized RSA signatures; RSA hash/algorithm mismatch; ECDSA high-bit and leading-zero components; out-of-range components; P-384 requires SHA-384; `ssh-keygen` verifies our signatures)
- [x] **1.6** `SshSig`: `BuildSignedData`, `SshSigContainer` parse/serialize, `Armor`/`Dearmor` (byte-identical to `ssh-keygen` output, 70-column LF lines), and `Verify` applying the rules of §1.3 in order. It returns an `SshSigError` reason for server logs
  Proof: `Roadmap=1.6`:
  - a known-answer test of the signed data
  - all 216 vectors verify and re-armor byte for byte
  - each §1.3 rule fails with its own reason (namespace, version, hash, key mismatch, substituted key, SHA-1 RSA, cross-type algorithm, malformed container)
  - a non-empty reserved field is ignored, as in OpenSSH
  - our containers verify with `ssh-keygen -Y verify`
- [x] **1.7** `tests/vectors/generate.sh`: creates keys of each type with `ssh-keygen`, signs fixed messages with `ssh-keygen -Y sign -n <ns>`, and writes the outputs. The outputs are **committed**, so tests on any OS don't need `ssh-keygen`. Currently 6 keys (Ed25519, ECDSA P-256/384/521, RSA 2048/3072) × 6 messages × 3 namespaces × 2 hashes = 216 signatures, each checked with `ssh-keygen -Y verify` during generation (see `tests/vectors/README.md`)
  Proof: `Roadmap=1.7` (the manifest covers every key type, namespace and hash; every file exists and is well formed; both RSA SHA-2 algorithms appear)
- [x] **1.8** `sshpoc selftest` also runs an SSHSIG round trip for Ed25519, ECDSA and RSA, so the SSH code is compiled and run inside the AOT binary on every CI target
  Proof: `Roadmap=1.8` (the self-test includes and passes all four SSHSIG checks); CI step "Smoke test"

**Done when:** all key types verify `ssh-keygen` signatures and reject every tampered case.

Status: **done**. CI run 46081468619 (commit `d32fb86`) passed on all six client targets
and the server job: 861 Core tests per platform and 872 on the server, nothing skipped
(`ssh-keygen` interop also ran on Windows, which ships OpenSSH), and `selftest
--require-aot` passed in every native binary.

That run's predecessor failed on Windows only. CNG rejects an off-curve ECDSA point with
`PlatformNotSupportedException` instead of `CryptographicException`, so a malformed key
escaped as the wrong exception type. Now fixed: `SshFormatException` on every platform.

Findings:
- `ssh-keygen -O hashalg=sha256` also switches the RSA signature to `rsa-sha2-256`, so both RSA algorithms are covered by real vectors.
- OpenSSH ignores a non-empty `reserved` field and always signs an empty one. We do the same.

---

## Phase 2: Signers (`SshAuth.Agent`)

- [x] **2.1** `ISshSigner { SshPublicKey PublicKey; ValueTask<SshSignature> SignAsync(ReadOnlyMemory<byte> data, CancellationToken) }` and `SshSigSigner.SignSshSigAsync`, which wraps any signer and outputs an SSHSIG container for a namespace and message. The container is verified against the signer's public key before it's returned, so a misbehaving signer fails at the client, not the server
  Proof: `Roadmap=2.1` (for the key-file signer, the real agent and the fake agent, with every key type and both hashes, the container verifies with `SshSig.Verify` and with `ssh-keygen -Y verify`, and RSA uses `rsa-sha2-512`; a signer that returns a corrupt signature or signs with another key raises `SignerException`)
- [x] **2.2** `IAgentTransport` with `UnixSocketTransport` and `NamedPipeTransport` (the Windows OpenSSH agent pipe), selected as described in §2. Unreachable or invalid endpoints raise `AgentUnavailableException`
  Proof: `Roadmap=2.2` (selection table: `SSH_AUTH_SOCK` set, empty or unset × Windows or not; a missing socket, an overlong socket path and a missing pipe are all "agent unavailable", not crashes; a full exchange over a real Unix socket and over a real named pipe, which .NET also supports on Unix, so it's tested on every OS); CI step "Agent interop" (the real Windows agent service over its pipe)
- [x] **2.3** `AgentClient`: list identities and sign (§2), with the RSA SHA-512 flag. Identities of types this project can't use (certificates, FIDO, DSA) are listed but not signable
  Proof: `Roadmap=2.3`:
  - against an in-process fake agent that behaves like OpenSSH's, including SHA-1 when no RSA flag is sent:
    - request frames are byte-exact, and flag 4 is sent for RSA only
    - all three failure codes (5, 30, 102) and an unknown key become `AgentFailureException`
    - a SHA-1 `ssh-rsa` reply is rejected
    - zero-length, oversized and truncated frames, unexpected types, malformed identity lists and sign responses, and a dropped connection are all `AgentProtocolException`
  - against a real `ssh-agent -D -a <sock>` with all six vector keys (Linux and macOS): every key is listed and every signature verifies

  CI step "Agent interop"
- [x] **2.4** `FileKeySigner`: unencrypted `openssh-key-v1` Ed25519, ECDSA and RSA. On Unix, key files accessible by group or others are refused. Every loaded key is checked by signing and verifying with its public half
  Proof: `Roadmap=2.4` (all six vector keys load with the right fingerprint and comment, and sign; these are refused with clear errors: passphrase-protected keys, both crafted and a real one from `ssh-keygen -N`, an unknown cipher, a KDF on an unencrypted key, group/other permissions on Unix, a check-byte mismatch, a swapped outer public key, a tampered private scalar or exponent, a mismatched embedded Ed25519 public key, bad padding, multiple keys, and PEM, public-key or garbage files; CRLF files load)
- [x] **2.5** `ClientPaths`: per-OS default key directory, config directory, `known_hosts`, `sessions.json` and default key files (architecture platform table). It's resolved from explicit platform, environment and home inputs, so each OS's rules are tested on every OS
  Proof: `Roadmap=2.5` (Linux defaults and the `XDG_CONFIG_HOME` rules: absolute only, trailing slash, empty; macOS ignores XDG; Windows `APPDATA` and its fallback; the current user's paths are rooted and match the running OS)
- [x] **2.6** Client CLI (`System.CommandLine`): `sshpoc keys` lists agent identities in `ssh-add -l` format and exit codes (0 listed, 1 empty, 2 no agent). `sshpoc sign -n <ns> [--key <fp> | --key-file <path>] [--hash] [file]` writes an armored SSHSIG like `ssh-keygen -Y sign`, so signing inside the native binary can be checked by OpenSSH
  Proof: `Roadmap=2.6` (`keys` with 0, 1 or several keys, an unsupported identity, no agent, an unreachable agent and a misbehaving agent; `sign` with the only key, selection by fingerprint, an ambiguous or unknown key, a key file with no agent, output accepted by `ssh-keygen`, conflicting options, a missing file, a bad hash); CI step "Agent interop" (the native binary lists a real agent's keys on Linux, macOS and Windows, and `ssh-keygen -Y verify` accepts its agent and key-file signatures for Ed25519, ECDSA and RSA)

**Done when:** `ssh-keygen` verifies our signatures from both the agent and the key file,
and `sshpoc keys` works as an AOT binary on all three OSes.

Status: **done on linux-x64**: 991/991 tests with nothing skipped, including the real
`ssh-agent`. The "Agent interop" script passes locally against OpenSSH's agent. The
Windows named-pipe agent and macOS are proven by the CI step on the next run.

Findings:
- An overlong `SSH_AUTH_SOCK` (more than 108 bytes on Linux, 104 on macOS) made .NET throw
  `ArgumentOutOfRangeException` from `UnixDomainSocketEndPoint`, which crashed the CLI. It's
  now reported as "agent unavailable". Tests and CI keep socket paths under `/tmp` for the
  same reason.
- A scripted fake agent must close the connection after a malformed reply, or the client
  waits forever. Agent I/O deliberately has no timeout, because a real agent may wait for a
  hardware touch. So agent tests bound themselves with `TestTimeout` (15 seconds).
- From the first CI run (46085976558), which failed on macOS and Windows:
  - **macOS:** .NET implements named pipes as Unix sockets under `$TMPDIR`
    (`/var/folders/…/T/CoreFxPipe_<name>`), so long pipe names exceed the 104-byte limit.
    `NamedPipeTransport` now reports this as "agent unavailable", and test pipe names are short.
  - **macOS:** signing with an inconsistent RSA key throws `CryptographicException` instead
    of producing a bad signature. The load-time check now catches it.
  - **Windows:** CNG signs RSA from `p` and `q` and ignores `d`, so a file with a corrupt `d`
    passed the sign-and-verify check. RSA keys are now validated explicitly (`n = p·q`,
    `q·iqmp ≡ 1 mod p`, `e·d ≡ 1 mod λ(n)`), so acceptance doesn't depend on the OS. Tests
    cover tampered `d`, `iqmp`, `p` and `q`.

---

## Phase 3: Server identity and certificate pinning

Comes before passwords: the client must never send a password to a server it hasn't pinned.

- [ ] **3.1** `SshAuth.Contracts` project: DTOs plus a source-generated `JsonSerializerContext`, shared by client and server (`IsAotCompatible=true`)
  Proof: `Roadmap=3.1` (every DTO round-trips through the generated context; the project is stamped trimmable); CI step "Publish client (Native AOT)"
- [ ] **3.2** Server host key: load `ssh_host_ed25519_key`, or generate one on first run (mode 0600), signing with the phase 2 `FileKeySigner`
  Proof: `Roadmap=3.2` (generated once and then reused; mode 0600; the file loads with `ssh-keygen -y`; signatures verify with the public key)
- [ ] **3.3** `POST /.well-known/sshpoc/host-proof` (§4)
  Proof: `Roadmap=3.3` (over real TLS, the signature verifies over the §4 message with the live certificate hash and namespace `sshpoc-host-v1`; each challenge gives a different signature; a malformed challenge → `400`; no authentication needed)
- [ ] **3.4** Client `KnownHostsStore`: TOFU prompt, match, and loud failure on a mismatch
  Proof: `Roadmap=3.4` (unknown host → prompt, then stored; matching host → no prompt; changed key → refused; file format and tolerance of comments and blank lines; several hosts; ports kept distinct)
- [ ] **3.5** Client certificate pinning: after the proof, accept only the proven cert hash on every connection to that authority. Works with the self-signed server certificate, with no `dotnet dev-certs` trust needed
  Proof: `Roadmap=3.5` (new connections with the proven certificate succeed; a swapped certificate without a proof is refused; a rotated certificate with the same host key re-proves and continues; a proof signed by an unpinned host key is refused)
- [ ] **3.6** Client CLI: `sshpoc connect` runs the host proof and shows the host key fingerprint
  Proof: `Roadmap=3.6` (first run prompts, second run is silent, a changed key fails with a non-zero exit); CI step "End-to-end"

**Done when:** the client trusts the server only through its pinned SSH host key.

---

## Phase 4: Accounts and password authentication

- [ ] **4.1** Server: EF Core + SQLite `AppDbContext` with Identity tables and the first migration (D11)
  Proof: `Roadmap=4.1` (migrations apply to an empty database; the model has no pending changes)
- [ ] **4.2** Identity setup (D10): `AddIdentityCore<AppUser>` with `SignInManager`, username and password rules, lockout, the bearer-token scheme, and Data Protection keys persisted to `config/dp-keys`
  Proof: `Roadmap=4.2` (accept/reject tables for usernames and passwords; lockout after 5 failures for 5 minutes; tokens stay valid across a server restart)
- [ ] **4.3** Endpoints `/auth/register`, `/auth/login`, `/auth/refresh` (§7.1, §7.2), with the dummy-hash check for unknown users and a rate limit on register and login
  Proof: `Roadmap=4.3`:
  - register → `201`; a duplicate → `409`; an invalid name or password → `400` with Identity's errors
  - wrong password, unknown user and a locked-out account all get an identical `401` body
  - unknown-user login takes as long as a wrong password (within a tolerance)
  - refresh issues new tokens and a used or garbage refresh token → `401`
  - the rate limit returns `429`
- [ ] **4.4** `GET /whoami` and `GET /account` for bearer requests
  Proof: `Roadmap=4.4` (correct username and `pwd` method; no token or an expired token → `401`)
- [ ] **4.5** Server-wide switches `AllowRegistration` and `PasswordAuthentication` (R6)
  Proof: `Roadmap=4.5` (register → `403` when disabled; login → `401` when password authentication is off, even for valid credentials)
- [ ] **4.6** Client: hidden password prompt and `--password-stdin`; `SessionStore` (§7.4); a `DelegatingHandler` that adds the bearer token and refreshes it; all over the phase 3 pin
  Proof: `Roadmap=4.6` (the session file has mode 0600 and the §7.4 format; refresh runs once when the access token expires; a password is never sent before the host proof; `--password-stdin` reads one line)
- [ ] **4.7** Client CLI: `register <username>`, `login <username>`, `logout`, `whoami`
  Proof: `Roadmap=4.7`; CI step "End-to-end" (the native binary runs register, login, whoami and logout against a test server)

**Done when:** `sshpoc register alice && sshpoc login alice && sshpoc whoami` prints
`alice (pwd)` from the AOT binary.

---

## Phase 5: SSH keys on accounts and signed requests

- [ ] **5.1** `SshKeys` table and migration; `ISshKeyStore` (lookup by fingerprint, add, remove)
  Proof: `Roadmap=5.1` (the unique fingerprint index holds under concurrent inserts; cascade delete with the user; `LastUsedAt` is throttled)
- [ ] **5.2** `POST /account/keys` with proof of possession (§8), `DELETE /account/keys/{fp}`, keys listed in `GET /account`
  Proof: `Roadmap=5.2` (a valid proof → `201`; a proof made for another account, server, certificate or key, or a stale ts, or a reused nonce → rejected; a key on another account → `409`; RSA under 2048 bits → rejected; remove → `204`)
- [ ] **5.3** `CanonicalRequest` builder (§3.1) in Core, shared by client and server
  Proof: `Roadmap=5.3` (known-answer strings; the raw target is kept encoded; always LF; the hash of an empty body; a lowercased authority)
- [ ] **5.4** `SshSigAuthenticationHandler` with the full §3.3 validation: timestamp window, `NonceCache` with insert-if-absent semantics, body hash with a buffering limit, raw target from `IHttpRequestFeature`, generic `401` with the reason logged on the server
  Proof: `Roadmap=5.4`:
  - one test per §3.3 step: malformed header, unknown key, stale ts, replayed nonce (including two concurrent requests), oversized body → `413`, modified body, modified query, wrong host, wrong certificate hash, a removed key
  - each returns an identical `401`, and the specific reason appears in the log
- [ ] **5.5** `Default` policy scheme that picks SshSig or Bearer by header prefix, with the same claims from both (D12)
  Proof: `Roadmap=5.5` (both methods give the same `NameIdentifier`/`Name` and the correct `amr`; an unknown scheme → `401`)
- [ ] **5.6** Client: `SshSigHandler` signs each request; method selection as in D13, remembering the last working key
  Proof: `Roadmap=5.6` (`--key` uses only that key; agent keys are tried in order after a `401`; the remembered key goes first; it falls back to the password session; `--auth` forces one method)
- [ ] **5.7** Client CLI: `account keys add [--key <fp> | --key-file <path>] [--comment]`, `account keys list`, `account keys remove <fp>`; `keys` (agent identities) shows which ones are on the account
  Proof: `Roadmap=5.7`; CI step "End-to-end" (add a key while logged in by password, then `logout`, then `whoami` shows `sshkey`)

**Done when:** after `sshpoc account keys add`, `sshpoc logout && sshpoc whoami` prints
`alice (sshkey SHA256:…)`.

---

## Phase 6: Managing sign-in methods

- [ ] **6.1** `POST /account/password/disable` and `/enable`, behind the `SshKeyOnly` policy (R3)
  Proof: `Roadmap=6.1` (through a bearer session → `403`; through a signed request → `204`; afterwards login → `401`; enable again → login works; enabling an account with no password requires `newPassword`)
- [ ] **6.2** `POST /account/password` (change) with the current password
  Proof: `Roadmap=6.2` (a wrong current password → `400`; the new password works and the old one doesn't)
- [ ] **6.3** R4: removing the last key while password login is disabled → `409`
  Proof: `Roadmap=6.3` (blocked while disabled; allowed when other keys remain or password login is on)
- [ ] **6.4** R5: disabling or changing the password rotates the security stamp; bearer requests check it (§7.3) and refresh rejects stale stamps
  Proof: `Roadmap=6.4` (an old access token → `401` within the cache window; an old refresh token → `401`; SSH-signed requests are unaffected)
- [ ] **6.5** Client CLI: `account password disable|enable|change`; `account` shows the account's state, like `sshd -T` for one user
  Proof: `Roadmap=6.5`; CI step "End-to-end" (the full lifecycle in [architecture.md § Account lifecycle](architecture.md#account-lifecycle))

**Done when:** the full lifecycle in [architecture.md § Account lifecycle](architecture.md#account-lifecycle)
runs end to end from the AOT client.

---

## Phase 7: Two-way hub

- [ ] **7.1** SignalR hub at `/hub`, `[Authorize]` through the `Default` policy scheme (both methods), with the methods in §5
  Proof: `Roadmap=7.1` (each hub method works over both methods; an unauthenticated upgrade → `401`; `Context.User` carries the D12 claims)
- [ ] **7.2** Client `HubConnection`: WebSockets only, `SkipNegotiation`, authenticated upgrade, cert pin, JSON hub protocol with the source-generated context (no MessagePack)
  Proof: `Roadmap=7.2` (no negotiate request is sent; a reused upgrade signature → rejected; a certificate swap → refused); CI step "Publish client (Native AOT)"
- [ ] **7.3** Automatic reconnect that authenticates again on each attempt
  Proof: `Roadmap=7.3` (after a server restart the client reconnects with a fresh nonce or a refreshed token)
- [ ] **7.4** `ConnectionRegistry` and the R5 aborts: key removed, password disabled or changed
  Proof: `Roadmap=7.4` (removing a key ends only that key's connections; disabling the password ends only password-authenticated connections; other accounts are unaffected)
- [ ] **7.5** Client CLI: `chat` (interactive broadcast), `ticks <n>`, `upload <file>`
  Proof: `Roadmap=7.5`; CI step "End-to-end" (two native clients, one on a key and one on a password, exchange messages)

**Done when:** one client on a key and one on a password chat through the hub, and
revoking each one's method disconnects it.

---

## Phase 8 (optional): Hub end-to-end encryption

- [ ] **8.1** Handshake messages and transcript (§6); only for SSH-key connections
  Proof: `Roadmap=8.1` (both sides derive the same keys; a wrong transcript signature, a downgraded AEAD list or a password-authenticated connection → handshake refused)
- [ ] **8.2** HKDF key schedule and AEAD framing with strict sequence numbers; ChaCha20-Poly1305 or AES-256-GCM negotiated inside the signed transcript
  Proof: `Roadmap=8.2` (a tampered, reordered or replayed frame closes the connection; both AEADs interoperate; nonces never repeat)
- [ ] **8.3** `chat --e2e` mode
  Proof: `Roadmap=8.3`; CI step "End-to-end" (hub frames captured inside TLS contain no plaintext)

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
