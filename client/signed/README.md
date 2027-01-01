# Signed client versions

The project's public keys (`*.pub`, OpenSSH lines) and the newest client version signed with one of them
(`client.json`) go here and are built into the server. `client.json` holds the macOS/Linux client
(`bootstrap.sh`) and, from ADR-0024, the Windows client (`bootstrap.ps1`) as a second part, each with its own
manifest and signature by the same key. Private keys never do. How they are made: `docs/RELEASE.md`,
"Signing a client version". How they are used: ADR-0013 and ADR-0024.
