# SSH-key authenticated client/server (proof of concept)

A terminal client and an ASP.NET Core server that authenticate with **SSH key pairs**,
without using the SSH protocol itself.

- **Accounts:** works like an SSH server. Create an account with a username and password
  (ASP.NET Core Identity), add your SSH public keys to it, then optionally turn password
  login off for that account.
- **Client identity:** every SSH-key request is signed with the user's private key (via
  `ssh-agent` or a key file) and checked against the keys on the account. Password logins
  get a short-lived Identity bearer token.
- **Server identity:** the server has its own SSH host key. The client pins it in a
  `known_hosts` file the first time it connects (trust on first use).
- **Two-way communication:** a SignalR hub. The connection is authenticated once, at the
  WebSocket upgrade, and then reused.
- **Transport:** TLS 1.3 for everything. Signatures are tied to the TLS certificate so a
  captured signature can't be relayed. There's an optional end-to-end encryption layer
  on the hub as a learning exercise.
- **Platforms:** the **client** must run on Linux, macOS and Windows and be published as a
  **Native AOT** binary. The server is a normal ASP.NET Core app; cross-platform and AOT
  support there is welcome but not required.

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Goals, threat model, components, design decisions |
| [docs/protocol.md](docs/protocol.md) | Wire formats: SSHSIG, request signing, host proof, hub auth, E2E handshake |
| [docs/roadmap.md](docs/roadmap.md) | Phased implementation steps with acceptance criteria |

## Status

Planning. See [docs/roadmap.md](docs/roadmap.md).
