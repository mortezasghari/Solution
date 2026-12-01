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
- [x] **2.4** `FileKeySigner` (now in `SshAuth.KeyFile`, used by the server and tests only, see 2.7): unencrypted `openssh-key-v1` Ed25519, ECDSA and RSA. On Unix, key files accessible by group or others are refused. Every loaded key is checked by signing and verifying with its public half
  Proof: `Roadmap=2.4` (all six vector keys load with the right fingerprint and comment, and sign; these are refused with clear errors: passphrase-protected keys, both crafted and a real one from `ssh-keygen -N`, an unknown cipher, a KDF on an unencrypted key, group/other permissions on Unix, a check-byte mismatch, a swapped outer public key, a tampered private scalar or exponent, a mismatched embedded Ed25519 public key, bad padding, multiple keys, and PEM, public-key or garbage files; CRLF files load)
- [x] **2.5** `ClientPaths`: per-OS default key directory, config directory, `known_hosts` and `sessions.json` (architecture platform table). It's resolved from explicit platform, environment and home inputs, so each OS's rules are tested on every OS
  Proof: `Roadmap=2.5` (Linux defaults and the `XDG_CONFIG_HOME` rules: absolute only, trailing slash, empty; macOS ignores XDG; Windows `APPDATA` and its fallback; the current user's paths are rooted and match the running OS)
- [x] **2.6** Client CLI (`System.CommandLine`): `sshpoc keys` lists agent identities in `ssh-add -l` format and exit codes (0 listed, 1 empty, 2 no agent). `sshpoc sign -n <ns> [--key <fp>] [--hash] [file]` signs through the agent and writes an armored SSHSIG like `ssh-keygen -Y sign`, so signing inside the native binary can be checked by OpenSSH
  Proof: `Roadmap=2.6` (`keys` with 0, 1 or several keys, an unsupported identity, no agent, an unreachable agent and a misbehaving agent; `sign` with the only key, selection by fingerprint, an ambiguous or unknown key, no agent, output accepted by `ssh-keygen`, a bad hash); CI step "Agent interop" (the native binary lists a real agent's keys on Linux, macOS and Windows, and `ssh-keygen -Y verify` accepts its agent signatures for Ed25519, ECDSA and RSA)
- [x] **2.7** The client never loads an SSH private key: it signs only through ssh-agent. The private-key parser lives in its own assembly, `SshAuth.KeyFile`, which the client doesn't reference, so it can't be compiled into the native binary
  Proof: `Roadmap=2.7` (the client's project graph and its assembly closure exclude `SshAuth.KeyFile`; `sign` has no key-file option); CI step "Agent interop" (the native binary rejects `--key-file` on every platform)

**Done when:** `ssh-keygen` verifies our signatures from the agent and from the key-file
signer, `sshpoc keys` works as an AOT binary on all three OSes, and the client can't load
a private key.

Status: **done**. CI run 46086302888 (commit 24d2b08) is green on all seven jobs. The
"Agent interop" step listed Ed25519, ECDSA and RSA keys and `ssh-keygen` accepted the native
binary's signatures on linux-x64/arm64, osx-arm64 and win-x64/arm64. On Windows this went
through the OpenSSH agent service's named pipe. The 8 tests skipped on Windows are the
real-agent tests (the CI step covers them there) and the Unix-permission test. Item 2.7 was
added afterwards, at the user's request: the client signs only through the agent.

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

- [x] **3.1** `SshAuth.Contracts` project: DTOs plus a source-generated `JsonSerializerContext`, shared by client and server (`IsAotCompatible=true`)
  Proof: `Roadmap=3.1` (every DTO round-trips through the generated context with camelCase names, and every public contract type is in the context; missing required members are rejected and unknown ones ignored; the project is stamped trimmable and depends on nothing else of ours); CI step "Publish client (Native AOT)"
- [x] **3.2** Server host key: load `ssh_host_ed25519_key`, or generate one on first run (mode 0600, plus a `.pub`), signing with the phase 2 `FileKeySigner` from `SshAuth.KeyFile` (the server may load key files; the client may not, 2.7). Adds an `openssh-key-v1` writer for Ed25519
  Proof: `Roadmap=3.2` (generated once and then reused, across a server restart too; mode 0600; a group-readable key and a non-Ed25519 key are refused; `ssh-keygen -y` reads the written file; re-encoding a vector's seed gives the vector's public key; signatures verify with the public key); CI step "Generated secrets are git-ignored"
- [x] **3.3** `POST /.well-known/sshpoc/host-proof` (§4), with the allowed authorities of §4.2
  Proof: `Roadmap=3.3` (over real TLS and with no authentication, the signature verifies over the §4 message with the live certificate hash and namespace `sshpoc-host-v1`, and fails for another namespace, authority or certificate; each challenge gets its own signature; ten malformed bodies → `400`; a `Host` the server doesn't vouch for → `421`; configured `PublicAuthorities` replace the bound addresses)
- [x] **3.4** Client `KnownHostsStore` and the canonical authority (§4.1)
  Proof: `Roadmap=3.4` (unknown, match and mismatch; the file format; comments, blank lines, CRLF and unparsable lines are tolerated and kept; several hosts; several keys for one host; ports are distinct hosts; appending after a missing final newline; canonical authorities from URLs and `Host` headers, and fifteen invalid ones rejected)
- [x] **3.5** Client certificate pinning (`PinnedServer`, §4.3): after the proof, accept only the proven cert hash on every connection to that authority. Works with the self-signed server certificate, with no `dotnet dev-certs` trust needed
  Proof: `Roadmap=3.5`:
  - new connections with the proven certificate succeed, while a normal client refuses the same server
  - a rotated certificate with the same host key re-proves, and the server sees nothing before the new proof
  - a swapped certificate and host key on the same host:port is refused, and the impostor receives nothing but host-proof calls
  - a proof signed by an unpinned host key is refused without prompting
  - **a proof relayed through a TLS-terminating MITM to the genuine server is refused**
- [x] **3.6** Client CLI: `sshpoc connect [--server] [--known-hosts] [--accept-new]` runs the host proof and shows the host key fingerprint; exit 0 verified, 1 verification failed or declined, 2 unreachable
  Proof: `Roadmap=3.6` (the first run prompts and stores, the second is silent; declining stores nothing; a changed key fails with OpenSSH's warning and leaves the file alone; `--accept-new` never overrides a changed key; no terminal without `--accept-new` refuses; the console prompt wants a full "yes"; non-https and unreachable servers → 2); CI step "End-to-end" (on every client OS, the native binary is refused without a terminal, stores the host with `--accept-new`, is silent on the second run, and refuses a changed key)

**Done when:** the client trusts the server only through its pinned SSH host key.

Status: **done**. CI run 46315185262 (commit `2435e88`) is green on all seven jobs. The
"End-to-end" step passed with the native binary on linux-x64/arm64, osx-arm64 and
win-x64/arm64: refused without a terminal, stored with `--accept-new`, silent on the second
run, and refused a changed key with OpenSSH's warning. Core tests: 1058 on Linux and macOS
with none skipped, and 1050 on Windows with the same 8 skips as phase 2.

Findings:
- `Base64Url.TryDecodeFromChars` throws `FormatException` for invalid characters. The
  "Try" only covers the destination size, so the challenge check catches it (a `400`, not a
  `500`).
- The default authority list doesn't cover `localhost` when the server is bound to
  `127.0.0.1`. That's intended: the host key signs only names the operator bound or
  configured.

---

## Phase 4: Accounts and password authentication

- [x] **4.1** Server: EF Core + SQLite `AppDbContext` with Identity tables, `UsedRefreshTokens` and the first migration (D11), applied at startup; the database file is created with mode 0600
  Proof: `Roadmap=4.1` (migrations apply to an empty database and again as a no-op; the model has no pending changes; the server creates and migrates its database on first start, mode 0600; a relative path resolves against the content root); CI step "Generated secrets are git-ignored" (`sshpoc.db` and `dp-keys`)
- [x] **4.2** Identity setup (D10): `AddIdentityCore<AppUser>` with `SignInManager`, username and password rules, lockout, the bearer-token scheme, and Data Protection keys persisted to `config/dp-keys`
  Proof: `Roadmap=4.2`:
  - accept/reject tables: 7 usernames accepted (case folded to lowercase, spaces trimmed) and 13 rejected (length, first character, symbols, non-ASCII, a Cyrillic look-alike, a zero-width space); 4 passwords accepted and 3 rejected
  - lockout after 5 failures for 5 minutes, even for the right password; 4 failures and a success reset the count
  - access and refresh tokens stay valid across a server restart; the key ring directory is mode 0700
- [x] **4.3** Endpoints `/auth/register`, `/auth/login`, `/auth/refresh` (§7.1, §7.2), with the dummy-hash check for unknown users and a rate limit on register and login
  Proof: `Roadmap=4.3`:
  - register → `201` with the stored name; a duplicate in any case → `409`; 8 concurrent registrations of one name create one account; an invalid name or password → `400` with Identity's errors; 9 malformed bodies → `400`
  - wrong password, unknown user and a locked-out account all get an identical `401` body
  - unknown-user login takes as long as a wrong password (median ratio between 0.5 and 2)
  - refresh issues new tokens that work; a used, concurrently reused, garbage, expired or access token → `401`
  - the rate limit returns `429` for register and login, and doesn't apply to refresh
- [x] **4.4** `GET /whoami` and `GET /account` for bearer requests
  Proof: `Roadmap=4.4` (correct username and `pwd` method; the account's state, with each account seeing only itself; no token, a garbage token, a refresh token or an expired token → `401`, and a refresh brings access back)
- [x] **4.5** Server-wide switches `AllowRegistration` and `PasswordAuthentication` (R6)
  Proof: `Roadmap=4.5` (register → `403` when disabled, while existing accounts still log in; login → the same `401` as a wrong password when password authentication is off, even for valid credentials, and refresh → `401`)
- [x] **4.6** Client: hidden password prompt and `--password-stdin`; `SessionStore` (§7.4); a `DelegatingHandler` that adds the bearer token and refreshes it; all over the phase 3 pin
  Proof: `Roadmap=4.6`:
  - the session file has mode 0600 (in a 0700 directory, tightened on rewrite) and the §7.4 format; no temp files are left; a corrupt file is an error naming it
  - refresh runs once when the server says the access token expired, and before sending a token within 30 seconds of its expiry; each refresh saves the new refresh token; a refused refresh asks to log in again
  - a password is never sent before the host proof, and isn't even asked for when the host is declined or its key changed
  - `--password-stdin` reads one line; the hidden prompt handles backspace (whole surrogate pairs) and never echoes
- [x] **4.7** Client CLI: `register <username>`, `login <username>`, `logout`, `whoami`
  Proof: `Roadmap=4.7` (the full cycle; case folding; a taken name, a short password and a wrong password → 1 with the server's reason; an interactive register asks twice; a spent refresh token asks to log in again; logout is local and per server; non-https → 2; unreachable → 2); CI step "End-to-end" (the native binary runs register, a refused wrong password, login, whoami twice, logout, and a refused whoami against a test server)

**Done when:** `sshpoc register alice && sshpoc login alice && sshpoc whoami` prints
`alice (pwd)` from the AOT binary.

Status: **done**. CI run 46492129306 (commit `f55124f`) is green on all seven jobs. The
"End-to-end" step's account flow passed with the native binary on linux-x64/arm64,
osx-arm64 and win-x64/arm64: register, a refused wrong password, login, `alice (pwd)` twice
on saved refresh tokens, logout, and a refused whoami. sessions.json went under
`XDG_CONFIG_HOME` on Linux and macOS and under `APPDATA` on Windows.

Findings:
- `UserManager.CreateAsync` validates the password before the username and stops at the
  first failure, so one `400` never reports both. The username validators run together.
- `MapIdentityApi`'s refresh tokens can be redeemed again and again until they expire. Ours
  are single use (D10), which makes a stolen refresh token visible but also means two
  clients can't share a session file.
- EF Core puts the model snapshot at a path built from `--namespace`. Omit the option:
  `--output-dir Accounts/Migrations` already gives the right namespace.
- A `bool` column with a database default makes EF warn, because `false` can't be told
  apart from "not set". `PasswordLoginEnabled` has no database default; the C# default is
  `true`.

---

## Phase 5: SSH keys on accounts and signed requests

- [x] **5.1** `SshKeys` table and migration; `ISshKeyStore` (lookup by fingerprint, add, remove)
  Proof: `Roadmap=5.1` (add, find, list and remove, each account seeing only its own keys; 16 concurrent inserts of one key across two accounts add it once; deleting an account removes its keys through the foreign key's `ON DELETE CASCADE`; `LastUsedAt` is written at most once a minute, even from a stale read; a row whose fingerprint doesn't match its blob isn't trusted)
- [x] **5.2** `POST /account/keys` with proof of possession (§8), `DELETE /account/keys/{fp}`, keys listed in `GET /account`
  Proof: `Roadmap=5.2`:
  - a valid proof → `201` for Ed25519, ECDSA P-256/384/521 and RSA 2048/3072; the key shows in `GET /account`, which also returns the account id the proof binds to
  - a proof for another account, server, certificate or namespace, or signed by another key, a timestamp 61 seconds off either way, a malformed nonce, a reused nonce or a replayed request → the same `400`, with the reason in the server log
  - the key on another account, or added twice → `409`; RSA 1024 → `400` "Key too weak" even with a valid proof; a malformed body, a malformed or DSA key, or a bad comment → `400`; no authentication → `401`
  - remove → `204` (a fingerprint with `/` and `+`, percent-encoded); a key not on the caller's account → `404`, and the owner keeps it
- [x] **5.3** `CanonicalRequest` builder (§3.1) in Core, shared by client and server
  Proof: `Roadmap=5.3` (byte-identical to the `canonical-request` test vector, and `ssh-keygen`'s signatures over that vector verify for all six keys; the raw target is kept encoded; always LF with no trailing newline; the hash of an empty body; a lowercased authority with its port; every field changes the message; a line break in any field is refused; the header round-trips and 16 malformed headers are rejected; the scheme is matched case-insensitively and exactly; the enrollment message)
- [x] **5.4** `SshSigAuthenticationHandler` with the full §3.3 validation: timestamp window, `NonceCache` with insert-if-absent semantics, body hash with a buffering limit, raw target from `IHttpRequestFeature`, generic `401` with the reason logged on the server
  Proof: `Roadmap=5.4`:
  - one test per §3.3 step: malformed headers (5 shapes, and two `Authorization` headers), unknown key, removed key, a `keyid` naming another enrolled key, stale ts (±61 s, and far off) while ±60 s passes, replayed nonce (sequential, across keys, and 12 concurrent copies of which exactly one gets in), oversized body → `413` (with and without `Content-Length`), modified body, query or method, a signature over the decoded target, wrong host, a `Host` the server doesn't serve, wrong certificate hash, another namespace
  - each returns an identical `401` (`WWW-Authenticate: SshSig`, empty body, same headers), and the specific reason appears in the handler's log
  - a signed request records `LastUsedAt`, and the endpoint can still read a body that was hashed
- [x] **5.5** `Default` policy scheme that picks SshSig or Bearer by header prefix, with the same claims from both (D12)
  Proof: `Roadmap=5.5` (both methods give the same `NameIdentifier`/`Name` and the correct `amr`, the fingerprint only for `sshkey` and the security stamp only for `pwd`; `GET /account` sees the same account; `sshsig` in lower case works; no header, `Basic`, `Negotiate`, a garbage bearer token, `SshSigX` or a bearer token in an SshSig header → `401`; a bad signature doesn't break anonymous endpoints)
- [x] **5.6** Client: `SshSigHandler` signs each request; method selection as in D13, remembering the last working key
  Proof: `Roadmap=5.6`:
  - `--key` uses only that key, with no fallback to other keys or the password; a key the agent doesn't hold fails before anything is sent
  - agent keys are tried in order after a `401` and the one that worked is saved; the remembered key goes first, and one that stopped working falls back to the rest; within one run the working key is reused directly
  - it falls back to the password session, but a working key wins and leaves the refresh token untouched; no agent in `auto` mode means the password
  - `--auth password` skips the keys, `--auth key` never uses the password, and without an agent it's an error; with nothing to try the message says how to log in
  - a body is resent with each key tried; sessions.json keeps a key-only entry, and logout keeps the remembered key
- [x] **5.7** Client CLI: `account keys add [--key <fp>] [--comment]` (the proof of possession is signed through the agent), `account keys list`, `account keys remove <fp>`; `keys` (agent identities) shows which ones are on the account
  Proof: `Roadmap=5.7` (add, logout, then `whoami` prints `alice (sshkey SHA256:…)`; add while signed in by another key; several agent keys without `--key`, a key the agent doesn't hold, or an empty agent → 2; adding a key that's already there is a no-op; a key on someone else's account → 1; with no way in it says to log in; list shows comments and last use; remove forgets the remembered key; removing an unknown key → 1; `keys --server` marks the keys on the account; the commands parse, and there's no key-file option); CI step "End-to-end" (with a real ssh-agent: `account keys add` while logged in by password, `account keys list`, `keys --server`, `logout`, `whoami` shows `sshkey`, `--auth password` is refused, and after `account keys remove` signed by that key, `whoami` is refused)

**Done when:** after `sshpoc account keys add`, `sshpoc logout && sshpoc whoami` prints
`alice (sshkey SHA256:…)`.

Status: **done on linux-x64**: 1408 tests, none skipped. The native binary ran the
"End-to-end" script locally against OpenSSH's ssh-agent and printed
`alice (sshkey SHA256:…)`. The other platforms are proven by the CI run of the commit that
ticks these items.

Findings:
- A `DelegatingHandler` disposes its inner handler. The pinned server's transport sits at
  the end of every authenticated client's chain, so the auth handler must not be disposed
  with the command; only the `HttpClient` (created with `disposeHandler: false`) is.
- `sessions.json` writes no `null` members, so every member of `SessionEntry` needs a default:
  a key-only entry has no username or refresh token, and reading it back would otherwise fail.
- A bare `Authorization: SshSig` (no parameters) must still reach the SshSig handler, or it
  gets the bearer handler's challenge. Client and server now share one scheme check.
- The bearer ticket's scheme is `Identity.Bearer:AccessToken`, not the scheme name; claims
  are what's compared, not the scheme.
- EF logs a unique-index violation at error level even when the code expects it, so adding a
  key checks for the fingerprint first and leaves the index to settle real races.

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
- [ ] **7.5** Client CLI: `hub broadcast` (interactive, plaintext, a transport demo), `hub ticks <n>`, `hub upload <file>`
  Proof: `Roadmap=7.5`; CI step "End-to-end" (two native clients, one on a key and one on a password, exchange broadcast messages)

**Done when:** one client on a key and one on a password exchange messages through the hub,
and revoking each one's method disconnects it. (This is the transport. The private chat is
phases 8–10.)

---

## Phase 8: Chat crypto (`SshAuth.Chat`, no network)

A new `IsAotCompatible` library, used by the client and by the server (for its checks).
Everything here is pure and deterministic given injected randomness and clock, so it is
proven without a server.

- [ ] **8.1** Device keys (X25519 only) and the device certificate (§9.1, §9.2), signed through any phase 2 `ISshSigner`
  Proof: `Roadmap=8.1` (a certificate signed through the real agent and the fake agent verifies with our verifier and with `ssh-keygen -Y verify -n sshpoc-chat-device-v1`; changing any signed field, or the namespace, breaks it)
- [ ] **8.2** Signed prekey (an SSHSIG from an account SSH key, through the agent) and one-time prekeys (§9.3); device verification (§9.5) as a pure function of the bundle and the pinned fingerprints
  Proof: `Roadmap=8.2` (`ssh-keygen -Y verify -n sshpoc-chat-spk-v1` accepts a signed prekey; a tampered SPK signature, an SPK signed by an unpinned key, a certificate from an unpinned key, a mismatched username or account id, and a device id that changed keys are all rejected; a bundle without an OPK is accepted)
- [ ] **8.3** X3DH (§9.7)
  Proof: `Roadmap=8.3` (both sides derive the same `SK` and `AD`, with and without an OPK; a recorded known-answer vector; an all-zero DH output aborts; an unknown SPK or OPK id is rejected; a consumed OPK can't be used again; the ephemeral key is not kept in any state)
- [ ] **8.4** Double Ratchet (§9.8) with a serializable state
  Proof: `Roadmap=8.4`:
  - long conversations in both directions, with DH steps; recorded known-answer vectors
  - out-of-order and dropped messages within `MAX_SKIP` decrypt; beyond it → rejected
  - a replayed message, a tampered header or a tampered ciphertext → rejected **with the state unchanged**
  - the state round-trips through JSON mid-conversation
  - forward secrecy: a state snapshot can't decrypt any message sent before it
  - recovery: after the victim's next DH step, a stolen snapshot can't decrypt new messages
- [ ] **8.5** Envelope encoding and padding (§9.9); `selftest` runs an X3DH plus ratchet round trip
  Proof: `Roadmap=8.5` (envelopes round-trip; an unknown version or kind → rejected; every padded length is a multiple of 256; malformed padding → rejected; over-long text → rejected); CI step "Smoke test" (the native binary's selftest covers chat crypto on every platform); CI step "Publish client (Native AOT)"

**Done when:** two in-memory devices hold a long, reordered, lossy conversation, and the
forward-secrecy and recovery tests pass on every client platform.

---

## Phase 9: Chat directory and mailbox (server)

- [ ] **9.1** Tables `ChatDevices`, `ChatPrekeys`, `ChatEnvelopes` and their migration
  Proof: `Roadmap=9.1` (cascade delete with the user and the device; claiming an OPK is atomic: concurrent bundle requests never get the same OPK)
- [ ] **9.2** Device endpoints (§9.4): register or replace the SPK, top up OPKs, delete, with the server checks
  Proof: `Roadmap=9.2` (a valid certificate → `201`; a certificate from a key not on the account, or for another account, username or authority → `400`; a bad `spk_sig` → `400`; more than `MaxDevicesPerAccount` → `409`; an account without an SSH key can't register a device)
- [ ] **9.3** Directory: list devices, and fetch bundles that consume one OPK each
  Proof: `Roadmap=9.3` (each bundle consumes exactly one OPK; when none are left the bundle has no OPK; an unknown user → `404`; the rate limit → `429`)
- [ ] **9.4** Mailbox (§9.10): `POST /chat/messages`, hub `ChatSend`, `ChatAttach` and `ChatEnvelope`, inbox and ack, TTL purge
  Proof: `Roadmap=9.4`:
  - a device set that doesn't match → `409` with the exact `missing` and `extra`
  - live push to an attached device; offline mail goes to the inbox; ack deletes it
  - attaching to another account's device fails; `X-Chat-Device` naming another account's device → `403`
  - the `from*` fields come from the authenticated caller, never from the body
  - an oversized envelope → `413`; expired envelopes are purged
- [ ] **9.5** R7: removing an SSH key removes the devices it certified and their mail
  Proof: `Roadmap=9.5` (only the devices certified by that key are removed; devices from other keys keep working)

**Done when:** the server's chat API passes against hand-built envelopes, and nothing in the
chat tables can be decrypted with anything the server holds.

---

## Phase 10: Chat client

- [ ] **10.1** `DeviceStore`: `chat init` creates the device, signs the certificate with an SSH key through the agent and registers it; SPK rotation (needs the agent; without one, the old SPK stays in use and a warning is shown) and OPK top-up; the `.lock`
  Proof: `Roadmap=10.1` (files have mode 0600; a second `init` changes nothing; a second process on the same device is refused; with an injected clock the SPK rotates after 7 days on the next run with an agent and the previous SPK still decrypts late prekey messages; no Ed25519 private key is created or stored; OPKs are topped up below 20)
- [ ] **10.2** `KnownContactsStore` (§9.6), including my own account
  Proof: `Roadmap=10.2`:
  - TOFU stores the key set; the same set is silent
  - an added key blocks sending until `chat trust`; a removed key is dropped with a notice; a changed account id blocks
  - `verified` survives updates; comments and blank lines are kept
  - **a test server that substitutes bob's device with one certified by another SSH key is refused**, and so is a key the server adds to my own account
- [ ] **10.3** `ChatSessionManager`: fan-out to every device, retry after a `409`, session choice when both sides started a session, de-duplication, and persisting before the ack (§9.10)
  Proof: `Roadmap=10.3`:
  - alice's message reaches both of bob's devices and alice's second device
  - a new device of bob's, announced by a `409`, gets a fresh session; a removed device is dropped
  - killing the client between decrypting and acking neither loses nor duplicates the message
  - two devices that start sessions at the same time converge
- [ ] **10.4** Client CLI: `chat init`, `chat devices`, `chat verify <user>`, `chat trust <user>`, `chat send <user> <text>`, `chat inbox`, and interactive `chat <user>` (line-based, live over the hub, with offline mail fetched on start)
  Proof: `Roadmap=10.4`; CI step "End-to-end" (two native clients chat both ways, live and offline; a dump of the server's database and the captured hub frames contain no plaintext)

**Done when:** alice and bob chat from the AOT clients on every platform, the server holds
only ciphertext, and a key the server substitutes is caught before any message is sent.

---

## Phase 11 (ideas, unscheduled)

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
- Client↔server hub encryption (protocol §6, formerly phase 8). Deferred because the chat is already end to end between devices
- Chat: group conversations (pairwise fan-out first, then sender keys or MLS)
- Chat: Double Ratchet header encryption, to hide ratchet keys and counters from the server
- Chat: encrypted local history, and moving history to a new device
- Chat: safety numbers (one combined fingerprint for both sides) and QR codes for `chat verify`
