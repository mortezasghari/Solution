# SSH-key authenticated client/server (proof of concept)

A terminal client and an ASP.NET Core server that authenticate with **SSH key pairs**,
without using the SSH protocol itself.

- **Accounts:** works like an SSH server. Create an account with a username and password
  (ASP.NET Core Identity), add your SSH public keys to it, then optionally turn password
  login off for that account.
- **Client identity:** every SSH-key request is signed with the user's private key (via
  `ssh-agent` only: the client never loads a private key) and checked against the keys on the account. Password logins
  get a short-lived Identity bearer token.
- **Server identity:** the server has its own SSH host key. The client pins it in a
  `known_hosts` file the first time it connects (trust on first use).
- **Two-way communication:** a SignalR hub. The connection is authenticated once, at the
  WebSocket upgrade, and then reused.
- **Transport:** TLS 1.3 for everything. Signatures are tied to the TLS certificate so a
  captured signature can't be relayed.
- **End-to-end encrypted chat:** 1:1 chat using the Signal protocol (X3DH plus Double
  Ratchet). The server only stores public keys and ciphertext. Each device's chat keys are
  certified by one of the account's SSH keys, and contacts are pinned like `known_hosts`.
- **Platforms:** the **client** must run on Linux, macOS and Windows and be published as a
  **Native AOT** binary. The server is a normal ASP.NET Core app; cross-platform and AOT
  support there is welcome but not required.

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Goals, threat model, components, design decisions |
| [docs/protocol.md](docs/protocol.md) | Wire formats: SSHSIG, request signing, host proof, hub auth, accounts, end-to-end encrypted chat |
| [docs/roadmap.md](docs/roadmap.md) | Phased implementation steps with acceptance criteria |

## Status

Phases 0–5 done: core crypto, ssh-agent signing, the server host key with `known_hosts` and certificate pinning (`sshpoc connect`), accounts with password login (`sshpoc register`, `login`, `whoami`, `logout`), and SSH keys on accounts with every request signed through the agent (`sshpoc account keys add|list|remove`). Next: phase 6, managing sign-in methods. See [docs/roadmap.md](docs/roadmap.md).
