# AEGIS Secure Vault

**Category:** Miscellaneous / Concurrency  
**Difficulty:** 6/10  
**Flag format:** `ETH{...}`

At 05:47, an anonymous message reaches your audit terminal:

> The sealed case never left the building. AEGIS says it did. Make the vault
> contradict itself before the morning review.

Explore the public catalogue, follow the archived audit trail, and recover the
suppressed transfer report. Everything needed to solve the challenge is inside
the offline executable.

## Choose your executable

- `aegis-vault-linux-amd64` — Linux on Intel/AMD 64-bit
- `aegis-vault-windows-amd64.exe` — Windows on Intel/AMD 64-bit
- `aegis-vault-macos-amd64` — macOS on Intel
- `aegis-vault-macos-arm64` — macOS on Apple Silicon

Keep the selected executable in this folder beside `vault.dat`, then run it
from a terminal. On Linux and macOS, make it executable first if necessary:

```sh
chmod +x ./aegis-vault-<platform>
./aegis-vault-<platform>
```

On Windows PowerShell:

```powershell
.\aegis-vault-windows-amd64.exe
```

Use `help` inside the vault to begin. Progressive hints are available in
`HINTS.md`.
