# Third-party notices

This project's own work is under the MIT licence (see [LICENSE](LICENSE)). It is a port, so much of it follows
other people's work, and what comes from them stays under their licences, listed here. The texts are in
[licenses](licenses).

Most of all, this is a modified version of Yelp's detect-secrets, rewritten in another language. What it takes
from there stays under the Apache License 2.0. If you pass this project on, keep that licence and these notices
with it.

| Work | What of it is here | Licence |
|---|---|---|
| [detect-secrets](https://github.com/Yelp/detect-secrets), Yelp Inc. and contributors | The whole program is a port of it. `src/python/sources.blood` holds its Python files unmodified | Apache 2.0, [detect-secrets.txt](licenses/detect-secrets.txt) |
| [Bandit](https://github.com/PyCQA/bandit), Hewlett-Packard Development Company, L.P. | The keyword rules, by way of detect-secrets | MIT, [bandit.txt](licenses/bandit.txt) |
| [pre-commit-hooks](https://github.com/pre-commit/pre-commit-hooks), Anthony Sottile and Ken Struys | The private key rules, by way of detect-secrets | MIT, [pre-commit-hooks.txt](licenses/pre-commit-hooks.txt) |
| [gibberish-detector](https://github.com/domanchi/gibberish-detector), Aaron Loo | The scoring in `src/filters` follows it | MIT, [gibberish-detector.txt](licenses/gibberish-detector.txt) |
| [PyYAML](https://pyyaml.org), Ingy döt Net and Kirill Simonov | `src/transform` reads YAML the way it does | MIT, [PyYAML.txt](licenses/PyYAML.txt) |
| [Python](https://www.python.org), Python Software Foundation | INI, JSON, regular expressions and command lines work the way its library does | PSF, [python.txt](licenses/python.txt) |
| [Requests](https://github.com/psf/requests), Copyright 2019 Kenneth Reitz | `src/verify` follows redirects, cookies and proxies the way it does | Apache 2.0, the same text as [detect-secrets.txt](licenses/detect-secrets.txt) |
| [urllib3](https://github.com/urllib3/urllib3), Andrey Petrov and contributors | `src/verify` unpacks replies the way it does | MIT, [urllib3.txt](licenses/urllib3.txt) |
| Unicode character data, Unicode, Inc. | The tables in `src/filters/tables.blood` | Unicode, [unicode.txt](licenses/unicode.txt) |
| [Blood](https://github.com/anomalyco/blood), Anomaly | Its standard library and `regex` package are part of the programs | MIT. Releases include its licence and notices |
| [musl](https://musl.libc.org), Rich Felker and contributors | Part of the static programs | MIT, [musl.txt](licenses/musl.txt) |

This project is not affiliated with Yelp.
