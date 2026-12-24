A native rewrite of Yelp's detect-secrets 1.5.0, for Linux on x86-64.

| Download | Use it for |
|---|---|
| `detect-secrets-x86_64-linux.tar.gz` | Ubuntu 22.04, Debian 12, Fedora, RHEL 9 or newer. The fastest on large repositories |
| `detect-secrets-x86_64-linux-static.tar.gz` | Older systems and Alpine. It starts faster, but takes several times as long on large repositories |
| `detect-secrets-extras-...` | The same, behaving like `pip install detect-secrets[gibberish,word_list]` |

Without `-n`, the programs send the secrets they find to the services they belong to, to check whether they
still work. The original does the same.

`--version` prints 1.5.0, the version of the original that this one matches. The known differences are in
[docs/PARITY.md](https://github.com/FuturixAI-and-Quantum-Works/detect-secrets-blood/blob/main/docs/PARITY.md#known-gaps).
