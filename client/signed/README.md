# Signed client versions

The project's public keys (`*.pub`, OpenSSH lines) and the newest client version signed with one of them
(`client.json`) go here and are built into the server. Private keys never do. How they are made: `docs/RELEASE.md`,
"Signing a client version". How they are used: ADR-0013.
