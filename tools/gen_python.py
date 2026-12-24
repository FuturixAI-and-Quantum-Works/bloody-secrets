#!/usr/bin/env python3
"""Write src/python/sources.blood: upstream's package, boot.py and helper.py as text.

Upstream's files are copied unchanged from the pinned commit. Rerun after editing boot.py or helper.py. With --check,
only say whether the file is up to date.
"""
import argparse
import sys

from refenv import check_reference
from refenv import REF
from refenv import REF_SHA
from refenv import ROOT

OUT = ROOT / 'src/python/sources.blood'
HEAD = f'''/// Python code for `helper.blood`. Written by `tools/gen_python.py`; don't edit.
///
/// `UPSTREAM` lists each file's name and length in characters, a blank line, and then all files. It is one
/// text because the program would have to adjust an array of texts whenever it starts.
///
/// It holds unmodified files of Yelp/detect-secrets at {REF_SHA},
/// copyright Yelp Inc. and its contributors, under the Apache License 2.0 (see `licenses/detect-secrets.txt`).
namespace detect_secrets.python

'''


def literal(text: str) -> str:
    out = []
    for c in text:
        if c in '\\"':
            out.append('\\' + c)
        elif c == '$':
            out.append('$$')
        elif c == '\t':
            out.append('\\t')
        elif c.isprintable() or c in ' \n':
            out.append(c)
        else:
            out.append('\\u{%x}' % ord(c))
    return '"' + ''.join(out) + '"'


def generate() -> str:
    files = sorted((REF / 'detect_secrets').rglob('*.py'))
    texts = [(f.relative_to(REF), f.read_text()) for f in files]
    package = ''.join(f'{name} {len(text)}\n' for name, text in texts) + '\n' + ''.join(text for _, text in texts)
    own = {name: (ROOT / f'src/python/{name.lower()}.py').read_text() for name in ('BOOT', 'HELPER')}
    return HEAD + '\n'.join(f'const {name}: str = {literal(text)}\n' for name, text in {'UPSTREAM': package, **own}.items())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    check_reference()
    text = generate()
    if args.check:
        if OUT.read_text() != text:
            print(f'{OUT.relative_to(ROOT)} is out of date; run tools/gen_python.py')
            return 1
        return 0
    OUT.write_text(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
