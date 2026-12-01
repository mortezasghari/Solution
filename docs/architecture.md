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
11. **End-to-end encrypted 1:1 chat:** the server is only a directory of public keys and a
    mailbox for ciphertext. Messages use the Signal protocol (X3DH plus Double Ratchet) for
    forward secrecy and recovery after a compromise. Each device's chat keys are certified
    by one of the account's SSH keys, and the client pins contacts' keys like `known_hosts`,
    so a server that substitutes keys is caught. See [D14–D17](#d14-chat-identity-is-rooted-in-the-accounts-ssh-keys)
    and protocol §9.

## Non-goals

- Not using the SSH transport protocol.
- No browser clients. Browsers can't set headers on WebSocket upgrades or talk to `ssh-agent`.
- No authorization model beyond "this request belongs to this account". No roles or
  admin users yet.
- No email: no confirmation, password reset or recovery codes. A user who disables
  password login and loses every key has lost the account. That's how SSH behaves too.
- No two-factor authentication for passwords (Identity supports it, but it's out of scope).
- Not production hardened. This is a proof of concept.
- Chat:
  - **Hiding metadata isn't a goal.** The server sees who messages whom, when, and roughly
    how much. Padding hides exact message lengths, but that's all.
  - No group chat. 1:1 only; a single conversation still spans every device on both accounts.
  - No message history on a new device. It sees only messages sent after it joins.
  - No encryption at rest beyond file mode 0600. A stolen unlocked device is out of scope.
  - Messages can be dropped or delayed by the server. That's an availability problem, not
    a confidentiality one, and the client doesn't try to detect it.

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
- **R7:** Removing an SSH key also removes every chat device that key certified, along with
  their queued messages. An account needs at least one SSH key to set up a chat device.
  After that, the device's own keys do the chat crypto, so the account can use chat over a
  password session too.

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
| **Online password guessing** | Identity lockout (5 failures, then 5 minutes) plus a per-address rate limit on `/auth/login` and `/auth/register` |
| **Offline cracking of a leaked database** | Identity's PBKDF2 password hasher; minimum length 12 |
| **Username enumeration through login timing** | Unknown usernames, locked-out accounts and disabled password logins still run a dummy hash check; every failure gets the same response. (Registration still reveals a taken name with `409`, as most sign-up forms do) |
| **Stolen password token** | Short access-token lifetime; security-stamp check on every request (R5). Refresh tokens work once, so a copied one dies when either party uses it |
| **Claiming someone else's public key** | Proof of possession when adding a key (R1) |
| **Locking yourself out** | R3 and R4 |
| Removed key keeps a long-lived hub connection | Removing a key aborts that key's hub connections (R5) |
| Stolen private key | Out of scope. Recommend `ssh-agent` with a passphrase or a hardware key |
| TLS-terminating proxy reading hub traffic | The certificate pin refuses any certificate the host key didn't prove. Chat content is end-to-end encrypted anyway |
| **Server (or a database leak) reads chat messages** | Signal protocol between devices. The server stores only ciphertext and deletes it once delivered |
| **Server substitutes a contact's keys** | Device certificates signed by SSH keys; contacts pinned in `known_contacts`; `chat verify` against a fingerprint obtained out of band |
| **Server adds a key or device to a contact's account** | A new SSH key on a pinned contact blocks sending until the user runs `chat trust`. New devices must carry a certificate from a pinned key |
| **Server hides one of the recipient's devices** | Every device gets its own copy, and the server rejects a send whose device set doesn't match. The client can't detect a server that lies about the device list |
| **A device key is stolen later** | Forward secrecy: message keys are deleted after use. One-time prekeys are deleted on both sides |
| **A device's current state is stolen** | Recovery: the next Diffie-Hellman ratchet step, at the peer's next reply, locks the attacker out again |
| **Message length leaks content** | Plaintext is padded to a multiple of 256 bytes |
| **Replayed or reordered chat messages** | Ratchet message keys work only once; envelope ids are de-duplicated; skipped keys are limited |

## Components

```
┌──────────────────────── Client (console) ────────────────────────┐
│ CLI commands (register, login, keys, account, whoami, chat)      │
│   │                                                              │
│   ├── HttpClient ── AuthHandler (DelegatingHandler) ───┐         │
│   │                  SshSig signature or Bearer token  │         │
│   └── HubConnection ── same auth on WebSocket upgrade ─┤         │
│                                                        ▼         │
│ ISshSigner: AgentSigner only (Unix socket | pipe)                │
│ KnownHostsStore (<config dir>/known_hosts)                       │
│ SessionStore    (<config dir>/sessions.json, password tokens)    │
│ Certificate pinning (validation callback)                        │
│ Chat: DeviceStore, SessionStore (ratchets), KnownContactsStore   │
│       (<config dir>/chat/<authority>/<username>/, mode 0600)     │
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
│ Chat directory (devices, prekeys) and mailbox (ciphertext only)  │
└──────────────────────────────────────────────────────────────────┘

Shared: SshAuth.Core (wire format, public keys, fingerprints, SSHSIG, canonical request)
        SshAuth.Chat (device certificates, X3DH, Double Ratchet, envelopes)
```

### Solution layout

```
Solution.slnx
Directory.Build.props          # net10.0, nullable, warnings as errors
Directory.Packages.props       # central package versions
src/
  SshAuth.Core/                # no ASP.NET dependency
  SshAuth.Agent/               # ISshSigner, ssh-agent client, client paths
  SshAuth.KeyFile/             # OpenSSH private-key files: server host key and tests only, never the client
  SshAuth.Contracts/           # request/response DTOs + source-generated JSON context (shared, AOT-safe)
  SshAuth.Chat/                # chat crypto: device certs, X3DH, Double Ratchet, envelopes (no network)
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
| `SshAuth.Core`, `SshAuth.Agent`, `SshAuth.Contracts`, `SshAuth.Chat` (used by the client) | **Required** | **Required** (`IsAotCompatible=true`) |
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
| Private files | `sessions.json` and the chat files: written with mode 0600. (The server's and tests' key-file loader refuses group/other-readable keys, like OpenSSH) | Same | Skipped (the profile directory's ACLs apply) |
| Crypto backend under .NET | OpenSSL | Apple Security / CryptoKit | CNG |
| TLS (measured in CI, .NET 10) | 1.3 | **1.2** (`ECDHE-ECDSA-AES256-GCM`) | 1.3 |
| `ChaCha20Poly1305.IsSupported` (measured in CI) | Yes | Yes | Yes (Windows 11 / Server 2025 runners) |

Consequences:
- The agent client hides the transport behind `IAgentTransport`, with a Unix socket and
  a named pipe implementation, chosen at runtime (decision D8).
- Signed text always uses `\n` explicitly, never `Environment.NewLine`.
- The minimum TLS version is 1.2. The security design (host proof plus certificate
  pinning) doesn't depend on 1.3.
- Chat (§9) uses AES-256-GCM only. It is available on every client platform, and a single
  fixed suite means there's nothing to negotiate or downgrade. The envelope's version byte
  leaves room to change it later.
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
code. **The client never loads an SSH private key.** The key-file signer (unencrypted
OpenSSH keys) lives in its own assembly, `SshAuth.KeyFile`. Only the server, for its host
key, and the tests use it. The client doesn't reference it, so the code isn't even in the
native binary (roadmap 2.7). The only private keys in the client are its X25519 chat keys
(D14), which can't sign.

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
| `sshpoc-chat-device-v1` | client (an account SSH key, via the agent) | Chat device certificate (§9.2) |
| `sshpoc-chat-spk-v1` | client (an account SSH key, via the agent) | Chat signed prekey (§9.3) |
| `sshpoc-e2e-v1` | both | Deferred hub E2E handshake (§6, roadmap ideas) |

### D7: Crypto libraries
- RSA, ECDSA, SHA-2, HKDF, AES-GCM and ChaCha20-Poly1305 come from the .NET base library.
- Ed25519 (and X25519 for chat) come from **BouncyCastle.Cryptography** (low-level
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
- usernames are 3–32 characters from `[a-z0-9._-]` and start with a letter or digit (so a
  name can't look like a command-line option). They're compared case-insensitively by
  storing them lowercase: `Alice` registers and logs in as `alice`. Surrounding spaces
  are trimmed; anything non-ASCII, including look-alikes, is rejected
- passwords are at least 12 characters, with no character-class rules (NIST SP 800-63B)
- lockout after 5 failures, for 5 minutes

Bearer tokens are protected by ASP.NET Data Protection. Its key ring is persisted to
`config/dp-keys` (mode 0700) so tokens survive a server restart. On Linux and macOS the
keys are stored unencrypted, like the host key next to them.

Refresh tokens are **single use**, which `MapIdentityApi` doesn't do: `/auth/refresh`
records the SHA-256 of each token it redeems, and a second redemption, even a concurrent
one, gets `401`. A thief who copies a refresh token gets one use at most, and the owner's
next refresh then fails, which shows that something is wrong.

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

`AppUser : IdentityUser` adds `PasswordLoginEnabled` (bool, default true). A
`UsedRefreshTokens` table (token hash as the primary key, expiry) makes refresh tokens
single use (D10); expired rows are deleted on each refresh. Schema changes use EF Core
migrations, created with the repo's local `dotnet ef` tool (`dotnet tool restore`) and
applied at startup. The database file is created with mode 0600: it holds password hashes.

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

Every attempt is a new signature with a new nonce, and a `401` means the server never ran
the request, so moving on to the next key is safe even for a `POST`; the body is buffered
so it can be sent again. Once a key works it's tried first for the rest of the run, and
once all keys failed the run goes straight to the password session. With `--key` there's
no fallback, to the password or to other keys. `account keys add` uses `--key` for the key
being added, not for authentication. Without an agent, `auto` uses the password session;
`--auth key` fails.

### D14: Chat identity is rooted in the account's SSH keys
SSH keys can only sign. `ssh-agent` won't do Diffie-Hellman with them, and RSA and ECDSA
keys aren't key-agreement keys anyway. So each client device generates its own chat keys,
**X25519 only**. Signing and key agreement stay separate:
- **signing** is always an SSH key in ssh-agent
- **key agreement** is always the device's X25519 keys, which never sign

One of the account's SSH keys signs a **device certificate** over the identity key, once,
and it also signs each weekly signed prekey, all through the agent. Signal instead signs
prekeys with the identity key (XEdDSA). We avoid that, so the client holds no signing key
at all (roadmap 2.7). Contacts therefore
trust a device because they trust the account's SSH key fingerprint, the same fingerprint
people already publish (for example on GitHub) and that phase 5 enrols.

### D15: The Signal protocol, composed from existing primitives
We implement X3DH and the Double Ratchet as specified by Signal (Marlinspike and Perrin).
Simpler "sealed box" messages would also be end to end, but a stolen device key would then
reveal every past message. The ratchet adds forward secrecy and recovery after a
compromise, which is the point for privacy. Primitives:
- X25519 from BouncyCastle (D7); signatures are SSHSIG through the agent (D14)
- HKDF-SHA256, HMAC-SHA256 and AES-256-GCM from .NET

Every derivation has its own `sshpoc-chat-*-v1` info string. Nothing is home-made below
the composition level. There are no official test vectors for this exact composition, so
the proofs are:
- both sides of every exchange agree
- every tampered input fails
- forward secrecy and recovery are demonstrated
- known-answer vectors are recorded once to catch regressions

### D16: A session per pair of devices, with fan-out
As in Signal's Sesame design, a message to bob is encrypted separately for each of bob's
devices *and* each of the sender's other devices, so your other devices see what you sent.
The server rejects a send whose device set doesn't exactly match its current list (`409`
with the missing and extra devices). The client then fetches bundles for new devices and
verifies them, or drops sessions for removed ones, and retries.

### D17: The server is untrusted for chat
For chat, the server is only a directory (device certificates, signed prekeys, one-time
prekeys) and a mailbox (opaque envelopes, deleted on ack or after 30 days). It verifies
device certificates and prekey signatures, but only to reject garbage early. The client
verifies everything itself and never relies on the server's checks. The server sets the
`from` fields of an envelope from the authenticated caller, but cryptographic sender
authentication comes from X3DH and the ratchet, not from those fields.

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
    "PublicAuthorities": [],
    "DataProtectionKeysPath": "config/dp-keys",
    "ClockSkew": "00:01:00",
    "MaxBodyBytesForSigning": 1048576,
    "AllowRegistration": true,
    "PasswordAuthentication": true,
    "AccessTokenLifetime": "00:15:00",
    "RefreshTokenLifetime": "7.00:00:00",
    "AuthRateLimitPermits": 10,
    "AuthRateLimitWindow": "00:01:00",
    "Chat": {
      "MaxDevicesPerAccount": 10,
      "MaxOneTimePrekeysPerDevice": 200,
      "MaxEnvelopeBytes": 65536,
      "EnvelopeTtl": "30.00:00:00"
    }
  }
}
```

Client (command-line options with defaults):
- `--server https://localhost:5001`
- `--key SHA256:…` selects an agent identity by fingerprint. There's no key-file option;
  add the key to the agent (`ssh-add`) instead
- `--auth auto|key|password` (default `auto`, see D13)
- `--known-hosts <client config dir>/known_hosts` (per-OS default, see the platform table)
- `--accept-new` adds an unknown host without asking (like OpenSSH's
  `StrictHostKeyChecking=accept-new`). A changed host key is refused regardless
