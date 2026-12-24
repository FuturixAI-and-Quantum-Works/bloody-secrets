A native rewrite of Yelp's detect-secrets 1.5.0, for Linux on x86-64 and ARM, and for Macs with Apple silicon.

| Download | Use it for |
|---|---|
| `bloody-secrets-x86_64-linux.tar.gz` | Ubuntu 22.04, Debian 12, Fedora, RHEL 9 or newer. The fastest on large repositories |
| `bloody-secrets-x86_64-linux-static.tar.gz` | Older systems and Alpine. It starts faster, but takes several times as long on large repositories |
| `bloody-secrets-aarch64-linux.tar.gz` | 64-bit ARM with the same systems, from the Raspberry Pi 4 on |
| `bloody-secrets-aarch64-linux-static.tar.gz` | 64-bit ARM with older systems and Alpine |
| `bloody-secrets-aarch64-macos.tar.gz` | Apple silicon with macOS 15 or newer. Not notarised: after a download with a browser, run `xattr -d com.apple.quarantine` on both programs |
| `bloody-secrets-extras-...` | The same, behaving like `pip install detect-secrets[gibberish,word_list]` |

Without `-n`, the programs send the secrets they find to the services they belong to, to check whether they
still work. The original does the same.

`--version` prints 1.5.0, the version of the original that this one matches. The known differences are in
[docs/PARITY.md](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/blob/main/docs/PARITY.md#known-gaps).
