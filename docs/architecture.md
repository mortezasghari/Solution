# Architecture

## Goals

1. Authenticate a terminal client to an ASP.NET Core server using an existing SSH key pair.
2. Authenticate **every** REST request on its own. No login step and no bearer tokens.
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

## Non-goals

- Not using the SSH transport protocol.
- No browser clients. Browsers can't set headers on WebSocket upgrades or talk to `ssh-agent`.
- No authorization model beyond "this key maps to this identity".
- No key enrolment UI. Keys are added by editing `authorized_keys`.
- Not production hardened. This is a proof of concept.

## Threat model

| Threat | Mitigation |
|---|---|
| Passive network attacker | TLS 1.3 |
| Active MITM with a certificate the client trusts (corporate proxy, mis-issued cert) | Server host-key pinning; every proof covers the TLS certificate hash |
| Replay of a captured signed request | Timestamp window plus a server-side nonce cache |
| Relay of a signed request to another server that trusts the same key | Signed data covers the host and the TLS certificate hash |
| Signature reused in another context (git signing, SSH login, our other proofs) | SSHSIG namespaces, one per purpose |
| Tampered request body or query | Body hash and raw request target are signed |
| Revoked key keeps a long-lived hub connection | `authorized_keys` is watched; matching connections are aborted |
| Stolen private key | Out of scope. Recommend `ssh-agent` with a passphrase or a hardware key |
| TLS-terminating proxy reading hub traffic | Optional end-to-end encryption on the hub (roadmap phase 7) |

## Components

```
┌──────────────────────── Client (console) ────────────────────────┐
│ CLI commands (whoami, post, chat)                                │
│   │                                                              │
│   ├── HttpClient ── SshSigHandler (DelegatingHandler) ──┐        │
│   └── HubConnection ── signed WebSocket upgrade ────────┤        │
│                                                         ▼        │
│ ISshSigner: AgentSigner (Unix socket | pipe) | FileKeySigner     │
│ KnownHostsStore (<config dir>/known_hosts)                       │
│ Certificate pinning (validation callback)                        │
└──────────────────────────────┬───────────────────────────────────┘
                               │ TLS 1.3
┌──────────────────────────────▼──────── Server (ASP.NET Core) ────┐
│ Kestrel (HTTPS only)                                             │
│ SshSigAuthenticationHandler  ── AuthorizedKeysStore (file watch) │
│                              ── NonceCache (IMemoryCache)        │
│ Minimal API: /whoami, /echo, /.well-known/sshpoc/host-proof      │
│ SignalR hub: /hub  ([Authorize], ConnectionRegistry for revoke)  │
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
  SshAuth.Server/              # ASP.NET Core app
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
| `SshAuth.Core`, `SshAuth.Agent` (used by the client) | **Required** | **Required** (`IsAotCompatible=true`) |
| `SshAuth.Server` | Nice to have | Nice to have, not a goal |

Because the server references `SshAuth.Core`, Core stays AOT-compatible anyway. The
server itself may use reflection-based features (regular `WebApplication.CreateBuilder`,
reflection JSON, MVC if ever needed).

### Client AOT rules

- `PublishAot=true`, `InvariantGlobalization=true`, trim and AOT analyzers on, and their
  warnings treated as errors through the existing `TreatWarningsAsErrors`.
- No reflection-based serialization. All JSON (host-proof DTOs, hub payloads) goes
  through a `System.Text.Json` source-generated `JsonSerializerContext`.
- SignalR client: JSON hub protocol only (MessagePack isn't AOT-safe), with the
  `JsonSerializerContext` added to the protocol's type resolver chain. Hub streaming
  element types must be reference types (records), not structs.
- CLI parsing with `System.CommandLine` 2.x, which is AOT-compatible. Avoid console
  libraries that aren't. If Spectre.Console is wanted, verify its AOT status first.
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
| Client config dir (`known_hosts`) | `$XDG_CONFIG_HOME/sshpoc` or `~/.config/sshpoc` | `~/.config/sshpoc` | `%APPDATA%\sshpoc` |
| Private key file permission check | Refuse if group/other readable (like OpenSSH) | Same | Skipped (ACLs) |
| Crypto backend under .NET | OpenSSL | Apple Security / CryptoKit | CNG |
| TLS | 1.3 | Depends on .NET version; may be 1.2 only. Verify in phase 0 | 1.3 |
| `ChaCha20Poly1305.IsSupported` | Yes (OpenSSL) | Check | Recent Windows only |

Consequences:
- The agent client hides the transport behind `IAgentTransport`, with a Unix socket and
  a named pipe implementation, chosen at runtime (decision D8).
- Signed text always uses `\n` explicitly, never `Environment.NewLine`.
- The minimum TLS version is 1.2. The security design (host proof plus certificate
  pinning) doesn't depend on 1.3.
- Phase 7 encryption uses ChaCha20-Poly1305 when supported and falls back to AES-256-GCM.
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

### D3: Per-request signatures, no session tokens
Every REST request carries its own signature. This is the point of the experiment.
Trade-off: one agent round trip per request, plus a nonce cache on the server.

### D4: TLS for confidentiality, SSH keys for identity
TLS 1.3 encrypts everything. SSH keys don't replace TLS. They authenticate both ends,
and every signature covers the SHA-256 of the server's TLS certificate (channel binding).
Because the client pins the certificate through the host key, a self-signed dev
certificate is acceptable once the host proof succeeds.

### D5: SignalR with a signed WebSocket upgrade
SignalR runs with WebSockets only and `SkipNegotiation = true`, so the connection starts
with a single HTTP request: the upgrade. That request is signed exactly like a REST
request and uses the same authentication handler. `Context.User` is then fixed for the
life of the connection. Reconnects re-sign.

### D6: Separate namespaces per purpose
| Namespace | Signed by | Purpose |
|---|---|---|
| `sshpoc-request-v1` | client | HTTP request (REST and hub upgrade) |
| `sshpoc-host-v1` | server | Host proof |
| `sshpoc-e2e-v1` | both | Optional hub E2E handshake transcript |

### D7: Crypto libraries
- RSA, ECDSA, SHA-2, HKDF, AES-GCM and ChaCha20-Poly1305 come from the .NET base library.
- Ed25519 (and X25519 for phase 7) come from **BouncyCastle.Cryptography** (low-level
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
Only the agent transport, default paths and the key-file permission check differ by OS.
They live behind small interfaces (`IAgentTransport`, `IClientPaths`) chosen with
`OperatingSystem.IsWindows()` and similar checks at startup. No `#if`, so one codebase is
analysed by AOT for every target.

### D9: AOT is a client constraint, not a server constraint
The client must ship as a single native binary per platform with fast startup and no
runtime install. The server is a normal ASP.NET Core app. Making it AOT would restrict
SignalR (no strongly typed hubs, source-generated JSON only) for little benefit in a
PoC. If server AOT is tried later, it needs `CreateSlimBuilder` +
`UseKestrelHttpsConfiguration()`.

## Configuration

Server (`appsettings.json`):
```json
{
  "SshAuth": {
    "AuthorizedKeysPath": "config/authorized_keys",
    "HostKeyPath": "config/ssh_host_ed25519_key",
    "ClockSkew": "00:01:00",
    "MaxBodyBytesForSigning": 1048576
  }
}
```

Client (command-line options with defaults):
- `--server https://localhost:5001`
- `--key SHA256:…` selects an agent identity by fingerprint, or `--key-file ~/.ssh/id_ed25519`
- `--known-hosts <client config dir>/known_hosts` (per-OS default, see the platform table)
