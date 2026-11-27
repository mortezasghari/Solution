# Architecture

## Goals

1. Authenticate a terminal client to an ASP.NET Core server using an existing SSH key pair.
2. Authenticate **every** REST request on its own. No login step and no bearer tokens.
3. Provide a two-way streaming channel that is authenticated once and then reused.
4. Authenticate the server to the client with an SSH host key (`known_hosts`-style pinning).
5. Encrypt all traffic.
6. Interoperate with real OpenSSH tools (`ssh-keygen`, `ssh-agent`) so the crypto can be
   checked against a reference implementation.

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
│ ISshSigner: AgentSigner (SSH_AUTH_SOCK) | FileKeySigner          │
│ KnownHostsStore (~/.config/sshpoc/known_hosts)                   │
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
- Ed25519 (and X25519 for phase 7) come from **NSec**, unless the target framework
  provides them natively. Check during phase 0.
- No home-made primitives. Only composition of standard ones.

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
- `--known-hosts ~/.config/sshpoc/known_hosts`
