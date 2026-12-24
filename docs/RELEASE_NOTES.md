A native rewrite of Yelp's detect-secrets 1.5.0, for Linux on x86-64 and ARM, and for Macs with Apple silicon.

| Download | Use it for |
|---|---|
| `bloody-secrets-x86_64-linux.tar.gz` | Any Linux on x86-64, including Alpine and old systems. Static |
| `bloody-secrets-aarch64-linux.tar.gz` | The same on 64-bit ARM, from the Raspberry Pi 4 on |
| `bloody-secrets-x86_64-linux-glibc.tar.gz` | Very large repositories, on Ubuntu 22.04, Debian 12, Fedora, RHEL 9 or newer |
| `bloody-secrets-aarch64-linux-glibc.tar.gz` | The same on 64-bit ARM |
| `bloody-secrets-aarch64-macos.tar.gz` | Apple silicon with macOS 15 or newer. Not notarised: after a download with a browser, run `xattr -d com.apple.quarantine` on both programs |
| `bloody-secrets-extras-...` | The same, behaving like `pip install detect-secrets[gibberish,word_list]` |

**The Linux names changed.** In v0.1.0, `...-linux` was the glibc build and `...-linux-static` the static one. Now
`...-linux` is static, and the glibc build is `...-linux-glibc`. The static programs start faster, so a pre-commit
hook on one file takes 0.34 ms instead of 0.57 ms. Very large scans are slightly slower: 12.2 ms instead of 10.0 ms
for the 6,815 files of Django on a machine with 16 threads. Scans with very many findings take longer with the
default download, 318 ms instead of 206 ms with 160,000 secrets in 3,000 files, so take `-glibc` for those.

Without `-n`, the programs send the secrets they find to the services they belong to, to check whether they
still work. The original does the same.

`--version` prints 1.5.0, the version of the original that this one matches. The known differences are in
[docs/PARITY.md](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/blob/main/docs/PARITY.md#known-gaps).
