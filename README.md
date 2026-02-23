# Pass-Keygen

**Deterministic key derivation powered by WebAuthn Passkeys.**

Pass-Keygen derives cryptographic keys (SSH, GPG, BIP39) from a hardware-backed Passkey. The same Passkey always produces the same keys — no key files to back up or sync.

- **Stateless** — no database, no config files. Keys are re-derived on-the-fly.
- **Hardware-rooted** — Root Secret comes from WebAuthn PRF (Secure Enclave / TPM), never leaves the hardware.
- **Workspace isolation** — each Passkey credential maps to a cryptographically isolated workspace.
- **Optional password** — bind a password into the derivation for defense-in-depth.
- **Extensible** — add custom algorithms and export targets via [extensions](#extensions).

## Quick Start

```bash
cargo install --path .    # Requires Rust 1.92+
```

```bash
pass-keygen ssh --identity github.com            # SSH Ed25519 → ~/.ssh/id_ed25519
pass-keygen gpg --identity user@example.com      # GPG key → stdout
pass-keygen bip39 --identity ethereum             # 24-word mnemonic → stdout
```

A browser window opens for Passkey authorization. After approval, keys are derived and output.

## Manifest

Define all keys in a YAML file and derive them in one shot:

```yaml
version: 1

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
    export:
      - path: "~/.ssh/id_ed25519_github"
        mode: "0600"
      - command: ["gh", "ssh-key", "add", "~/.ssh/id_ed25519_github.pub"]
      - extension: github
        config:
          key_title: "pass-keygen: github.com"

  - derive:
      type: gpg
      version: v1
      inputs:
        identity: user@example.com
    export:
      - command: ["gpg", "--import", "--batch"]

  - derive:
      type: bip39
      version: v1
      inputs:
        identity: ethereum
```

```bash
pass-keygen --manifest keys.yaml
pass-keygen --manifest https://example.com/keys.yaml --manifest-http-header "Authorization: Bearer <token>"
```

Each key supports multiple exports. Export failures do not block subsequent exports — all targets are attempted and failures are reported at the end.

### Export types

| Type | Syntax | Description |
|------|--------|-------------|
| File | `path: "~/.ssh/id_ed25519"` | Write to file, optional `mode: "0600"` |
| Command | `command: ["gpg", "--import"]` | Pipe key data to stdin |
| Extension | `extension: github` | Delegate to external extension, with optional `config` |

## Extensions

Pass-Keygen uses a unified extension system for both key derivation and export. Built-in algorithms (SSH, GPG, BIP39) and export methods (file, command) are internal extensions. Custom extensions are external programs communicating via **stdin/stdout** NDJSON pipes.

### Custom algorithm

`derive.type` accepts any string. Built-in types are handled in-process; unknown types look for `pass-keygen-ext-<name>` on `PATH`:

```yaml
- derive:
    type: age
    version: v1
    inputs:
      identity: backup@home
    extension_binary: /path/to/pass-keygen-ext-age   # optional override
    extension_config:                                  # optional, passed to extension
      format: x25519
```

### Extension protocol

Extensions are executables using NDJSON over stdin/stdout (stderr for diagnostics). JSON-RPC 2.0 inspired.

**1. Initialize** — handshake with capability negotiation:

```jsonc
// pass-keygen → extension
{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocol_version":1,"host_version":"0.1.0","capabilities":["export"]}}
// extension → pass-keygen
{"jsonrpc":"2.0","id":0,"result":{"protocol_version":1,"name":"github","version":"0.1.0","capabilities":["export"]}}
```

**2. Export** — deliver key to target (export extensions):

```jsonc
// pass-keygen → extension
{"jsonrpc":"2.0","id":1,"method":"export","params":{"key_type":"ssh","identity":"github.com","key_data":{"format":"keypair","private_key":"<base64>","public_key":"<base64>"},"config":{...}}}
// extension → pass-keygen
{"jsonrpc":"2.0","id":1,"result":{"status":"ok","message":"uploaded"}}
// or retryable error:
{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"rate limited","data":{"retryable":true,"retry_after_secs":60}}}
```

**3. Derive** — generate key from seed (algorithm extensions):

```jsonc
// pass-keygen → extension
{"jsonrpc":"2.0","id":1,"method":"derive","params":{"identity":"backup@home","seed":"<base64 32B>","config":{}}}
// extension → pass-keygen
{"jsonrpc":"2.0","id":1,"result":{"key_data":{"format":"keypair","private_key":"<base64>","public_key":"<base64>"}}}
```

**4. Shutdown** — notification, then stdin closes:

```jsonc
{"jsonrpc":"2.0","method":"shutdown"}
```

`key_data.format`: `"keypair"` (fields: `private_key`, `public_key`) or `"blob"` (field: `data`). All binary data is Base64 encoded.

Retryable errors are retried up to 3 times with the specified delay.

## How It Works

```
Passkey (PRF)  ──┐           ┌──  Mnemonic (recovery, planned)
                 ▼           ▼
              Root Secret (32 B)
                     │
               HKDF-SHA256
          (type, version, identity)
                     │
           ┌─────────┼─────────┐
           ▼         ▼         ▼
        SSH key   GPG key   BIP39 mnemonic
```

> **Same credential + same password + same (type, version, identity) → same key. Always.**

Each key type gets a domain-separated HKDF `info` string, ensuring independent, collision-free derivation.

## CLI Reference

```
pass-keygen [OPTIONS] <COMMAND>

Commands:
  ssh    Derive SSH Ed25519 key pair
  gpg    Derive GPG key (Ed25519 + Cv25519)
  bip39  Derive BIP39 24-word mnemonic

Options:
  -m, --manifest <PATH|URL>       Batch derivation from manifest
      --manifest-http-header <H>  HTTP header for remote manifest (repeatable)
  -u, --username <NAME>           Passkey username (default: system user)
  -w, --workspace <NAME>          Workspace name
  -p, --with-password             Bind a password into derivation
  -f, --force                     Overwrite existing files
      --open-browser <BOOL>       Auto-open browser (default: true)
  -h, --help / -V, --version
```

## Security Notes

- Root Secret is derived from WebAuthn PRF inside the authenticator hardware; it never leaves the secure element.
- The ephemeral localhost server does **not** verify WebAuthn assertion signatures — this is intentional. The PRF output itself proves hardware possession, and since Pass-Keygen is stateless (no stored credentials), there is no public key to verify against.
- GPG keys use a fixed creation timestamp (2026-01-01 UTC) for deterministic output.

## License

Apache-2.0
