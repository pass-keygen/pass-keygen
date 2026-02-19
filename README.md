# Pass-Keygen

**Deterministic key derivation powered by WebAuthn Passkeys.**

Pass-Keygen derives long-lived cryptographic keys (SSH, GPG, BIP39 mnemonics) from a hardware-backed Passkey instead of generating and storing them randomly. The same Passkey always produces the same keys — no key files to back up, sync, or worry about losing.

## Why Pass-Keygen?

### No More Key Management Headaches

Traditional workflows require you to generate random private keys, store them safely, back them up, and synchronize them across machines. Lose the file, lose access. Pass-Keygen flips the model: your Passkey **is** your key. Derive it on any device, any time, and get the exact same result.

### Hardware-Rooted Security

Your Root Secret comes from the **WebAuthn PRF extension**, computed inside a Secure Enclave / TPM. The secret never leaves the hardware — Pass-Keygen only sees the derived output.

### Fully Stateless

Pass-Keygen stores **nothing** — no key database, no config files, no caches. Every key is re-derived on-the-fly from your Passkey and a deterministic protocol. Uninstall and reinstall freely; your keys are always recoverable.

### Workspace Isolation

Each Passkey credential maps to a separate **workspace**. Workspaces are cryptographically isolated: compromising one workspace reveals nothing about another.

### Optional Password Binding

Add an optional workspace-level password for defense-in-depth. Even if someone gains access to your Passkey, they still need the password to derive your keys.

### Recovery via Mnemonic (planned)

Export your Root Secret as a **BIP39 mnemonic** (24 words) for disaster recovery. Re-import it on a new device to restore all derived keys — no Passkey hardware required.

> **Note:** Mnemonic import (`--root-secret-from=recovery-code`) is planned for a future release and is not yet available.

### Manifest-Driven Batch Derivation

Define all your keys in a single YAML manifest and derive them in one shot. Manifests can be loaded from a local file or fetched from a remote URL (with custom HTTP headers for private endpoints).

## Supported Key Types

| Type | Algorithm | Output |
|------|-----------|--------|
| SSH | Ed25519 | OpenSSH private key + `.pub` |
| GPG | Ed25519 (sign) + Cv25519 (encrypt) | ASCII Armored secret key |
| BIP39 | 256-bit entropy | 24-word mnemonic phrase |

> **Note:** GPG keys use a fixed creation timestamp (2026-01-01 UTC) to ensure deterministic output — the same inputs always produce byte-identical certificates.

## Installation

```bash
cargo install --path .
```

Requires Rust **1.92+** (2024 edition, see `rust-toolchain.toml`).

## Quick Start

### Derive an SSH key (default Passkey flow)

```bash
pass-keygen ssh --identity github.com
```

A browser window opens for Passkey authorization. After approval, the Ed25519 key pair is written to `~/.ssh/id_ed25519` (and `id_ed25519.pub`).

### Derive a GPG key

```bash
pass-keygen gpg --identity user@example.com
```

Prints the ASCII-armored GPG secret key to stdout. Pipe it into `gpg --import --batch` to import directly.

### Generate a BIP39 mnemonic

```bash
pass-keygen bip39 --identity ethereum
```

Outputs a 24-word mnemonic to the console, ready for wallet import.

## Advanced Usage

### Workspace password

Add an extra layer of protection with `--with-password`. The password is entered interactively (never on the command line) and bound into the Root Secret derivation:

```bash
pass-keygen --with-password ssh --identity github.com
```

### Recovery from mnemonic (planned)

> **Note:** This feature is planned for a future release and is not yet available.

If you've previously exported your Root Secret as a mnemonic, you will be able to derive keys without the original Passkey:

```bash
pass-keygen --root-secret-from=recovery-code ssh --identity github.com
```

You will be prompted to enter the 24-word mnemonic interactively.

### Custom username & workspace

```bash
pass-keygen --username alice --workspace company-a ssh --identity github.com
```

### Manifest-based batch derivation

Create a `keys.yaml`:

```yaml
version: 1

# Optional: lock username/workspace (not editable on auth page).
# Omit to use CLI --username/--workspace and allow web editing.
# username: alice
# workspace: company-a

keys:
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
    export:
      - path: "~/.ssh/id_ed25519_github"
        mode: "0600"
      - command: ["gh", "ssh-key", "add", "~/.ssh/id_ed25519_github.pub"]  # Add public key to GitHub

  - derive:
      type: gpg
      version: v1
      inputs:
        identity: user@example.com
    export:
      - command: ["gpg", "--import", "--batch"]
      - command: ["gh", "gpg-key", "add", "-"]  # Add GPG key to GitHub (stdin)
  - derive:
      type: bip39
      version: v1
      inputs:
        identity: ethereum
```

> **GitHub CLI scope**: `gh ssh-key add` and `gh gpg-key add` require the `admin:public_key` scope. If you see HTTP 404, run:
> ```bash
> gh auth refresh -h github.com -s admin:public_key
> ```

Then run:

```bash
pass-keygen --manifest keys.yaml
```

All keys are derived and exported in one go. Manifests also support remote URLs:

```bash
pass-keygen \
  --manifest https://example.com/keys.yaml \
  --manifest-http-header "Authorization: Bearer <token>"
```

### Force overwrite existing files

```bash
pass-keygen -f ssh --identity github.com
```

### Disable automatic browser opening

```bash
pass-keygen --open-browser=false ssh --identity github.com
```

## How It Works

```
┌────────────────────┐                       ┌────────────────────┐
│  WebAuthn Passkey   │                       │      Mnemonic      │
│  (per workspace)    │                       │  (recovery import) │
└─────────┬──────────┘                       └─────────┬──────────┘
          │ PRF (eval.first)                           │ BIP39 decode
          └──────────────┐              ┌──────────────┘
                         ▼              ▼
                   ┌─────────────────────────────┐
                   │       Root Secret (32 B)     │
                   └──────────────┬──────────────┘
                                  │
                            HKDF-SHA256
                       (domain-separated info)
                                  │
                    ┌─────────────┼─────────────┐
                    ▼             ▼              ▼
                SSH key       GPG key      BIP39 mnemonic
```

1. **Root Secret** — obtained from the Passkey's PRF extension (or imported from a mnemonic). Optionally mixed with a workspace password.
2. **HKDF derivation** — each key type gets its own domain-separated `info` string (`type`, `version`, `identity`), ensuring independent, collision-free derivation.
3. **Key serialization** — derived bytes are encoded into standard formats (OpenSSH, PGP Armor, BIP39 words) and exported to files, commands, or stdout.

## Protocol Guarantee

> **Same credential + same password + same derivation descriptor → same key. Always.**

The derivation result is uniquely determined by:

- The Passkey credential (per workspace)
- The password (empty string if unset)
- The key descriptor: `(type, version, identity)`

Changing any one of these produces a cryptographically unrelated key.

## Security Model

### Why the server does not verify WebAuthn signatures

Pass-Keygen runs a **one-time, ephemeral HTTP server** on `localhost` (random port) whose sole purpose is to facilitate the WebAuthn ceremony and collect the **PRF output**. The server intentionally discards the WebAuthn authentication state and does **not** verify assertion signatures. This is not an oversight — it is a consequence of the stateless design and how WebAuthn / Passkeys work.

**Stateless ⇒ no public key to verify against.** WebAuthn signature verification requires the Relying Party to store the credential public key at registration time and look it up at authentication time. Pass-Keygen is fully stateless — it keeps no database, no config files, no credential store. When a user re-derives keys on a new machine (or after reinstalling), there is simply no stored public key to compare against. Persisting credentials would defeat the "nothing to back up" promise.

**PRF can only be obtained through a WebAuthn ceremony.** The WebAuthn PRF extension (`prf.eval.first`) is evaluated *inside* the authenticator's secure element during `navigator.credentials.get()`. There is no shortcut — the browser and authenticator enforce that a full ceremony must occur. Pass-Keygen needs the PRF output, not an identity proof, so the ceremony is a necessary vehicle rather than the goal.

**The PRF output itself proves hardware possession.** The PRF result is computed using the credential private key, which never leaves the authenticator hardware. Producing a correct PRF output for a given credential is equivalent to proving possession of that credential's private key. Explicit signature verification would be redundant.

**Threat boundary: local machine.** The ephemeral server binds to `localhost`, serves exactly one flow, and shuts down. Any process that can reach this port already has local code execution on the same machine — at which point it could read the derived key files directly. Server-side signature verification would not raise the security bar in this threat model.

## CLI Reference

```
pass-keygen [OPTIONS] <COMMAND>

Options:
  -u, --username <NAME>           Passkey username (default: system user)
  -w, --workspace <NAME>          Workspace name
  -p, --with-password             Enable workspace password binding
  -r, --root-secret-from <MODE>   Root Secret source: passkey (default) | recovery-code
      --open-browser <BOOL>       Auto-open browser for auth (default: true)
  -m, --manifest <PATH|URL>       Manifest file or URL for batch derivation
      --manifest-http-header <H>  HTTP header for manifest download (repeatable)
  -f, --force                     Overwrite existing key files
  -h, --help                      Print help
  -V, --version                   Print version

Commands:
  ssh    Derive SSH ed25519 key pair
  gpg    Derive GPG key (Ed25519 + Cv25519)
  bip39  Derive BIP39 24-word mnemonic
```

## License

Apache-2.0
