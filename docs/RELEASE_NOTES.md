A native rewrite of Yelp's detect-secrets 1.5.0, for Linux on x86-64 and ARM, and for Macs with Apple silicon.

New in this version:

- **A Python package.** `import detect_secrets` works as with the original, with the same modules, functions and
  results. Large files and repositories gain most: all of Django takes 17 ms instead of 11 s on 16 threads. Single lines
  and tiny files gain little. [How to install it](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets#python-package)
- **It isn't on PyPI yet.** Anything there with the name `bloody-secrets` isn't ours. Install the wheel from this page,
  and uninstall `detect-secrets` first.
- **Scans that find very many secrets take about half the time** and less than half the memory.

| Download | Use it for |
|---|---|
| `bloody-secrets-x86_64-linux.tar.gz` | Ubuntu 22.04, Debian 12, Fedora, RHEL 9 or newer, on x86-64 |
| `bloody-secrets-aarch64-linux.tar.gz` | The same on 64-bit ARM, from the Raspberry Pi 4 on |
| `bloody-secrets-x86_64-linux-static.tar.gz` | Alpine and older systems, on x86-64 |
| `bloody-secrets-aarch64-linux-static.tar.gz` | The same on 64-bit ARM |
| `bloody-secrets-aarch64-macos.tar.gz` | Apple silicon with macOS 15 or newer. Not notarised: after a download with a browser, run `xattr -d com.apple.quarantine` on both programs |
| `bloody-secrets-extras-...` | The same programs, behaving like `pip install detect-secrets[gibberish,word_list]` |
| `bloody_secrets-...whl` | Python 3.8 or newer: `import detect_secrets` and the commands, for `pip install`. [Which one](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets#python-package) |

**Alpine, or a Linux older than Ubuntu 22.04 or Debian 12, needs `-static`.** The plain programs fail there, with
`not found` on Alpine and ``version `GLIBC_...' not found`` on old systems. The static ones start a little faster, so
they are also a fine choice for a hook alone, but scans take longer with them.

Without `-n`, the programs send the secrets they find to the services they belong to, to check whether they
still work. The original does the same.

`--version` prints 1.5.0, the version of the original that this one matches. The known differences are in
[docs/PARITY.md](https://github.com/FuturixAI-and-Quantum-Works/bloody-secrets/blob/main/docs/PARITY.md#known-gaps).
