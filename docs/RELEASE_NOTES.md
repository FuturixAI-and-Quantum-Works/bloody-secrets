A native rewrite of Yelp's detect-secrets 1.5.0, for Linux on x86-64 and ARM, and for Macs with Apple silicon.

New in this version:

- **Linux on 64-bit ARM and Macs with Apple silicon.** Every change is now compared with the original on both.
- **The static programs are up to five times faster on large repositories** than those of v0.1.0. That is with one
  worker for each of 16 threads; small scans gain less. The plain programs are a little faster too.

| Download | Use it for |
|---|---|
| `bloody-secrets-x86_64-linux.tar.gz` | Ubuntu 22.04, Debian 12, Fedora, RHEL 9 or newer, on x86-64 |
| `bloody-secrets-aarch64-linux.tar.gz` | The same on 64-bit ARM, from the Raspberry Pi 4 on |
| `bloody-secrets-x86_64-linux-static.tar.gz` | Alpine and older systems, on x86-64 |
| `bloody-secrets-aarch64-linux-static.tar.gz` | The same on 64-bit ARM |
| `bloody-secrets-aarch64-macos.tar.gz` | Apple silicon with macOS 15 or newer. Not notarised: after a download with a browser, run `xattr -d com.apple.quarantine` on both programs |
| `bloody_secrets-...whl` | Python 3.8 or newer: `import detect_secrets` and the commands, for `pip install`. [Which one](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets#python-package) |
| `bloody-secrets-extras-...` | The same, behaving like `pip install detect-secrets[gibberish,word_list]` |

**Alpine, or a Linux older than Ubuntu 22.04 or Debian 12, needs `-static`.** The plain programs fail there, with
`not found` on Alpine and ``version `GLIBC_...' not found`` on old systems. The static ones start a little faster, so
they are also a fine choice for a hook alone, but scans take longer with them.

Without `-n`, the programs send the secrets they find to the services they belong to, to check whether they
still work. The original does the same.

`--version` prints 1.5.0, the version of the original that this one matches. The known differences are in
[docs/PARITY.md](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/blob/main/docs/PARITY.md#known-gaps).
