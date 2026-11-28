# Architecture

## Goals

1. Authenticate a terminal client to an ASP.NET Core server using an existing SSH key pair.
2. Authenticate **every** SSH-key request on its own: no login step and no bearer tokens
   for SSH keys.
3. Provide a two-way streaming channel that is authenticated once and then reused.
4. Authenticate the server to the client with an SSH host key (`known_hosts`-style pinning).
5. Encrypt all traffic.
6. Interoperate with real OpenSSH tools (`ssh-keygen`, `ssh-agent`) so the crypto can be
   checked against a reference implementation.
7. **Client is multiplatform:** it builds, runs and passes tests on Linux, macOS and
   Windows (x64 and arm64).
8. **Client is Native AOT:** it publishes with `PublishAot=true` and no trim or AOT
   warnings. See [Platform and AOT requirements](#platform-and-aot-requirements).
9. Server: cross-platform and AOT are nice to have, not required.
10. **Accounts, like an SSH server:** create an account with a username and password, add
    SSH keys to it (like `~/.ssh/authorized_keys`), and turn password login off for the
    account once a key works. Built on **ASP.NET Core Identity**. See
    [Account lifecycle](#account-lifecycle).

## Non-goals

- Not using the SSH transport protocol.
- No browser clients. Browsers can't set headers on WebSocket upgrades or talk to `ssh-agent`.
- No authorization model beyond "this request belongs to this account". No roles or
  admin users yet.
- No email: no confirmation, password reset or recovery codes. A user who disables
  password login and loses every key has lost the account. That's how SSH behaves too.
- No two-factor authentication for passwords (Identity supports it, but it's out of scope).
- Not production hardened. This is a proof of concept.

## Account lifecycle

```
 register (username + password)
        │
        ▼
 ┌──────────────┐   add SSH key (with proof of possession)   ┌──────────────────────┐
 │ password     │ ─────────────────────────────────────────▶ │ password + SSH keys  │
 │ only         │ ◀───────────────────────────────────────── │                      │
 └──────────────┘        remove the last key                 └──────────┬───────────┘
                                                                        │ disable password
                                                                        │ (request must be
                                                                        │  SSH-key signed)
                                                                        ▼
                                                             ┌──────────────────────┐
                                                             │ SSH keys only        │
                                                             │ (like PasswordAuth-  │
                                                             │  entication no)      │
                                                             └──────────────────────┘
                                                               enable password again:
                                                               SSH-key signed request
```

Rules enforced by the server:
- **R1:** Adding a key requires proof that the caller holds its private key, so nobody can
  claim someone else's public key (protocol §8).
- **R2:** A fingerprint belongs to at most one account.
- **R3:** Password login can be disabled only by a request **signed with one of the
  account's SSH keys**. A password session can't do it, which proves a key works before
  the password is switched off.
- **R4:** The last key can't be removed while password login is disabled. The account
  can never be left with no way in.
- **R5:** Disabling password login, changing the password, or removing a key ends
  existing sessions that depend on it: password tokens for the first two, live hub
  connections using that key for the third.
- **R6:** Server-wide switches, like `sshd_config`: `AllowRegistration` and
  `PasswordAuthentication`. The second turns password login off for every account.

## Threat model

| Threat | Mitigation |
|---|---|
| Passive network attacker | TLS 1.3 |
| Active MITM with a certificate the client trusts (corporate proxy, mis-issued cert) | Server host-key pinning; every proof covers the TLS certificate hash |
| **MITM capturing a password** | The client sends a password only to a server whose host key is pinned (protocol §4 runs first) |
| Replay of a captured signed request | Timestamp window plus a server-side nonce cache |
| Relay of a signed request to another server that trusts the same key | Signed data covers the host and the TLS certificate hash |
| Signature reused in another context (git signing, SSH login, our other proofs) | SSHSIG namespaces, one per purpose |
| Tampered request body or query | Body hash and raw request target are signed |
| **Online password guessing** | Identity lockout (5 failures, then 5 minutes) plus a rate limit on `/auth/login` |
| **Offline cracking of a leaked database** | Identity's PBKDF2 password hasher; minimum length 12 |
| **Username enumeration through login timing** | Unknown usernames still run a dummy hash check; every failure gets the same response |
| **Stolen password token** | Short access-token lifetime; security-stamp check on every request (R5) |
| **Claiming someone else's public key** | Proof of possession when adding a key (R1) |
| **Locking yourself out** | R3 and R4 |
| Removed key keeps a long-lived hub connection | Removing a key aborts that key's hub connections (R5) |
| Stolen private key | Out of scope. Recommend `ssh-agent` with a passphrase or a hardware key |
| TLS-terminating proxy reading hub traffic | Optional end-to-end encryption on the hub (roadmap phase 8) |

## Components

```
┌──────────────────────── Client (console) ────────────────────────┐
│ CLI commands (register, login, keys, account, whoami, chat)      │
│   │                                                              │
│   ├── HttpClient ── AuthHandler (DelegatingHandler) ───┐         │
│   │                  SshSig signature or Bearer token  │         │
│   └── HubConnection ── same auth on WebSocket upgrade ─┤         │
│                                                        ▼         │
│ ISshSigner: AgentSigner (Unix socket | pipe) | FileKeySigner     │
│ KnownHostsStore (<config dir>/known_hosts)                       │
│ SessionStore    (<config dir>/sessions.json, password tokens)    │
│ Certificate pinning (validation callback)                        │
└──────────────────────────────┬───────────────────────────────────┘
                               │ TLS 1.3
┌──────────────────────────────▼──────── Server (ASP.NET Core) ────┐
│ Kestrel (HTTPS only)                                             │
│ Policy scheme "Default": picks a scheme by Authorization prefix  │
│   ├── SshSig handler ── SshKeyStore (DB) ── NonceCache           │
│   └── Identity bearer token handler ── security stamp check      │
│ ASP.NET Core Identity: UserManager, SignInManager, hasher, lock  │
│ EF Core + SQLite: users, SSH keys                                │
│ Endpoints: /auth/*, /account/*, /whoami, /.well-known/sshpoc/*   │
│ SignalR hub: /hub ([Authorize], ConnectionRegistry for revoke)   │
│ HostKey (server's own SSH key, used to sign host proofs)         │
└──────────────────────────────────────────────────────────────────┘

Shared: SshAuth.Core (wire format, public keys, fingerprints, SSHSIG, canonical request)
```

### Solution layout

```
Solution.slnx
Directory.Build.props          # net10.0, nullable, warnings as errors
Directory.Packages.props       # central package versions
src/
  SshAuth.Core/                # no ASP.NET dependency
  SshAuth.Agent/               # ISshSigner, ssh-agent client, key-file signer
  SshAuth.Contracts/           # request/response DTOs + source-generated JSON context (shared, AOT-safe)
  SshAuth.Server/              # ASP.NET Core app (Identity, EF Core, SignalR)
  SshAuth.Client/              # console app
tests/
  SshAuth.Core.Tests/          # unit tests + ssh-keygen test vectors
  SshAuth.Integration.Tests/   # client ↔ server over real Kestrel + TLS
  vectors/                     # generate.sh + generated keys/signatures
```

## Platform and AOT requirements

### Scope

| Project | Linux / macOS / Windows | Native AOT |
|---|---|---|
| `SshAuth.Client` | **Required** | **Required** (`PublishAot=true`) |
| `SshAuth.Core`, `SshAuth.Agent`, `SshAuth.Contracts` (used by the client) | **Required** | **Required** (`IsAotCompatible=true`) |
| `SshAuth.Server` | Nice to have | Nice to have, not a goal |

Because the server references `SshAuth.Core` and `SshAuth.Contracts`, those stay
AOT-compatible anyway. The server itself may use reflection-based features (EF Core,
Identity, regular `WebApplication.CreateBuilder`).

### Client AOT rules

- `PublishAot=true`, `InvariantGlobalization=true`, trim and AOT analyzers on, and their
  warnings treated as errors through the existing `TreatWarningsAsErrors`.
- No reflection-based serialization. All JSON (auth, account, host-proof, hub payloads)
  goes through the `System.Text.Json` source-generated `JsonSerializerContext` in
  `SshAuth.Contracts`.
- SignalR client: JSON hub protocol only (MessagePack isn't AOT-safe), with the
  `JsonSerializerContext` added to the protocol's type resolver chain. Hub streaming
  element types must be reference types (records), not structs.
- CLI parsing with `System.CommandLine`, which is AOT-compatible. Avoid console libraries
  that aren't. If Spectre.Console is wanted, verify its AOT status first.
- Password prompts use `Console.ReadKey(intercept: true)`, which works on all three OSes
  and under AOT, plus `--password-stdin` for scripts and tests.
- Every third-party package in the client graph must be AOT-clean. The AOT publish
  enforces this, because any trim or AOT warning fails the build. Current graph:
  BouncyCastle.Cryptography and System.CommandLine.
- Native AOT can't cross-compile between operating systems. Each OS/architecture binary
  is published on that OS (a CI matrix). Linux needs `clang` and `zlib1g-dev`.

Target runtime identifiers for the client: `linux-x64`, `linux-arm64`, `osx-arm64`,
`osx-x64`, `win-x64`, `win-arm64`.

### Platform differences the client must handle

| Concern | Linux | macOS | Windows |
|---|---|---|---|
| ssh-agent transport | Unix socket `$SSH_AUTH_SOCK` | Unix socket `$SSH_AUTH_SOCK` (launchd) | Named pipe `\\.\pipe\openssh-ssh-agent`; a Unix socket if `SSH_AUTH_SOCK` is set (e.g. Git Bash) |
| Default key dir | `~/.ssh` | `~/.ssh` | `%USERPROFILE%\.ssh` |
| Client config dir (`known_hosts`, `sessions.json`) | `$XDG_CONFIG_HOME/sshpoc` or `~/.config/sshpoc` | `~/.config/sshpoc` | `%APPDATA%\sshpoc` |
| Private key and `sessions.json` permissions | Key files: refuse if group/other readable (like OpenSSH). `sessions.json`: written with mode 0600 | Same | Skipped (the profile directory's ACLs apply) |
| Crypto backend under .NET | OpenSSL | Apple Security / CryptoKit | CNG |
| TLS (measured in CI, .NET 10) | 1.3 | **1.2** (`ECDHE-ECDSA-AES256-GCM`) | 1.3 |
| `ChaCha20Poly1305.IsSupported` (measured in CI) | Yes | Yes | Yes (Windows 11 / Server 2025 runners) |

Consequences:
- The agent client hides the transport behind `IAgentTransport`, with a Unix socket and
  a named pipe implementation, chosen at runtime (decision D8).
- Signed text always uses `\n` explicitly, never `Environment.NewLine`.
- The minimum TLS version is 1.2. The security design (host proof plus certificate
  pinning) doesn't depend on 1.3.
- Phase 8 encryption uses ChaCha20-Poly1305 when supported and falls back to AES-256-GCM.
  The choice is part of the signed handshake.
- Test vectors are committed to the repo, with a `.gitattributes` that marks them binary,
  so Windows CRLF conversion can't corrupt signed messages. Tests that need `ssh-keygen`
  or `ssh-agent` are skipped when the tool isn't available.

## Design decisions

### D1: SSHSIG as the signature format
OpenSSH's `PROTOCOL.sshsig` (used by `ssh-keygen -Y sign/verify`) signs arbitrary data
under a **namespace**. We use it instead of a custom format because:
- namespaces prevent cross-protocol reuse of signatures
- `ssh-keygen` gives us a reference implementation for test vectors in both directions
- it already defines how each key type signs (Ed25519, ECDSA, RSA with SHA-2)

### D2: Sign with `ssh-agent`
The client asks the agent to sign and never handles private key material. Passphrases,
hardware keys and third-party agents (1Password, Bitwarden, gpg-agent) work without extra
code. A key-file signer (unencrypted OpenSSH keys only) is a fallback for tests and CI.

### D3: SSH keys sign every request; passwords get a short-lived token
- **SSH key:** every request carries its own signature. This is the point of the
  experiment. Trade-off: one agent round trip per request, plus a nonce cache on the
  server.
- **Password:** sending the password with every request would mean running a deliberately
  slow PBKDF2 check on every call. Instead `/auth/login` swaps the password for an
  Identity **bearer token** (short access token plus refresh token), as `MapIdentityApi`
  does.

### D4: TLS for confidentiality, SSH keys for identity
TLS 1.3 encrypts everything. SSH keys don't replace TLS. They authenticate both ends,
and every signature covers the SHA-256 of the server's TLS certificate (channel binding).
Because the client pins the certificate through the host key, a self-signed dev
certificate is acceptable once the host proof succeeds. Passwords are sent only after
that pinning.

### D5: SignalR with an authenticated WebSocket upgrade
SignalR runs with WebSockets only and `SkipNegotiation = true`, so the connection starts
with a single HTTP request: the upgrade. That request is authenticated like any REST
request, either SSH-signed or with a bearer token, through the same handlers.
`Context.User` is then fixed for the life of the connection. Reconnects authenticate
again.

### D6: Separate namespaces per purpose
| Namespace | Signed by | Purpose |
|---|---|---|
| `sshpoc-request-v1` | client | HTTP request (REST and hub upgrade) |
| `sshpoc-enroll-v1` | client | Proof of possession when adding a key to an account |
| `sshpoc-host-v1` | server | Host proof |
| `sshpoc-e2e-v1` | both | Optional hub E2E handshake transcript |

### D7: Crypto libraries
- RSA, ECDSA, SHA-2, HKDF, AES-GCM and ChaCha20-Poly1305 come from the .NET base library.
- Ed25519 (and X25519 for phase 8) come from **BouncyCastle.Cryptography** (low-level
  `Org.BouncyCastle.Math.EC.Rfc8032.Ed25519` / `Rfc7748.X25519` APIs). Decided in phase 0:
  - neither .NET 10 nor .NET 11 has built-in Ed25519/X25519
  - both NSec and BouncyCastle AOT-publish without warnings and pass sign/verify/tamper
    checks on linux-x64
  - BouncyCastle is fully managed, so the client stays **one native file**; NSec needs a
    `libsodium` native library shipped beside the binary for every RID
- No home-made primitives. Only composition of standard ones.
- Whatever is chosen must be AOT-clean and must work on all six client runtime
  identifiers.

### D8: Platform-specific code isolated behind interfaces
Only the agent transport, default paths and file-permission handling differ by OS. They
live behind `IAgentTransport` (Unix socket or named pipe, chosen by `AgentTransports.Select`)
and `ClientPaths.Resolve(platform, environment, home)`. Both are pure functions of their
inputs, so every OS's rules are tested on every OS, and `OperatingSystem.IsWindows()` and
similar checks only feed those inputs at startup. No `#if`, so one codebase is analysed by
AOT for every target.

### D9: AOT is a client constraint, not a server constraint
The client must ship as a single native binary per platform with fast startup and no
runtime install. The server is a normal ASP.NET Core app with EF Core and Identity, which
need reflection. Making it AOT would also restrict SignalR (no strongly typed hubs,
source-generated JSON only) for little benefit in a PoC.

### D10: ASP.NET Core Identity, with our own small endpoints instead of `MapIdentityApi`
We use the standard pieces: `AddIdentityCore<AppUser>`, `UserManager`, `SignInManager`,
the PBKDF2 password hasher, lockout, the security stamp, and the Identity bearer-token
scheme (`IdentityConstants.BearerScheme`). We don't use `MapIdentityApi`, because:
- it registers with **email** as the username, and we want plain usernames
- it maps endpoints we don't want (email confirmation, forgot password, 2FA management)
- R3 and R4 need custom checks around password changes anyway

The endpoints are about 100 lines over `UserManager` and `SignInManager`. Response shapes
match `MapIdentityApi` (`AccessTokenResponse`), so switching later is easy.

Identity settings:
- usernames are 3–32 characters from `[a-z0-9._-]`, compared case-insensitively
- passwords are at least 12 characters, with no character-class rules (NIST SP 800-63B)
- lockout after 5 failures, for 5 minutes

Bearer tokens are protected by ASP.NET Data Protection. Its key ring is persisted to
`config/dp-keys` so tokens survive a server restart.

### D11: SQLite through EF Core
One file, no server process, and it runs on all three OSes. The tables are Identity's
plus `SshKeys`:

| Column | Notes |
|---|---|
| `Id` | primary key |
| `UserId` | foreign key to `AspNetUsers`; cascade delete |
| `Fingerprint` | `SHA256:…`, **unique index** (R2), used for lookup on every signed request |
| `KeyType`, `PublicKeyBlob` | blob as raw bytes; compared byte-for-byte (protocol §1.3 rule 3) |
| `Comment` | from the client, like the authorized_keys comment |
| `CreatedAt`, `LastUsedAt` | `LastUsedAt` is updated at most once a minute per key |

`AppUser : IdentityUser` adds `PasswordLoginEnabled` (bool, default true). Schema changes
use EF Core migrations.

This replaces the earlier `authorized_keys` file. The SshSig handler looks keys up
through `ISshKeyStore`, so a file-based store could come back later as another
implementation.

### D12: One policy scheme in front of two handlers
The `Default` policy scheme forwards by the `Authorization` header prefix:
`SshSig …` goes to the SshSig handler, and `Bearer …` goes to the Identity bearer handler.
Endpoints just use `[Authorize]`. Both handlers produce the same claims:

| Claim | Value |
|---|---|
| `NameIdentifier` | account id |
| `Name` | username |
| `amr` | `sshkey` or `pwd` (authentication method, after RFC 8176) |
| `ssh_key_fingerprint` | only for `sshkey` |
| security stamp | only for `pwd`; checked against the database on each request (R5) |

Policies:
- `Authenticated`: the default
- `SshKeyOnly`: `amr = sshkey`, required to disable or enable password login (R3)

An account with password login disabled has its bearer tokens rejected even if one is
still unexpired, because disabling the password rotates the security stamp.

### D13: How the client picks a method, as ssh does
1. If `--key` is given, use only that key.
2. Otherwise try each agent identity, starting with the one that last worked for this
   server (remembered in `sessions.json`). A `401` moves on to the next one.
3. If no key works and a password session exists, use its bearer token, refreshing it
   when expired.
4. Otherwise fail with a hint: `sshpoc login` or `sshpoc account keys add`.

`--auth key|password` forces one method.

## Configuration

Server (`appsettings.json`):
```json
{
  "ConnectionStrings": {
    "Default": "Data Source=config/sshpoc.db"
  },
  "SshAuth": {
    "TlsCertificatePath": "config/tls.pfx",
    "HostKeyPath": "config/ssh_host_ed25519_key",
    "DataProtectionKeysPath": "config/dp-keys",
    "ClockSkew": "00:01:00",
    "MaxBodyBytesForSigning": 1048576,
    "AllowRegistration": true,
    "PasswordAuthentication": true,
    "AccessTokenLifetime": "00:15:00",
    "RefreshTokenLifetime": "7.00:00:00"
  }
}
```

Client (command-line options with defaults):
- `--server https://localhost:5001`
- `--key SHA256:…` selects an agent identity by fingerprint, or `--key-file ~/.ssh/id_ed25519`
- `--auth auto|key|password` (default `auto`, see D13)
- `--known-hosts <client config dir>/known_hosts` (per-OS default, see the platform table)
