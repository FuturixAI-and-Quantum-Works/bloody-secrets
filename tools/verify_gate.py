#!/usr/bin/env python3
"""Compare verification with the reference: every request sent, and what comes of every answer.

    .venv-plain/bin/python tools/verify_gate.py [--cases N] [--seed N] [--jobs N] [--only MODE] [--case SEED]
    .venv-plain/bin/python tools/verify_gate.py --programs [...]
    .venv-extras/bin/python tools/verify_gate.py [...]

Findings, their surroundings, the server's answers, the clock and the environment are random. Secrets
are made up at run time. No real service is ever contacted, by either program: both run inside
`tools/verify_jail.py`, where the kernel lets them connect to one port and nothing else, and that port
belongs to `tools/verify_server.py`. The gate checks the jail before it starts.

Compared for one plugin on one line, and for whole scans by `scan`, `detect-secrets-hook`,
`--only-allowlisted` and `--string`: the requests in order (method, URL, tunnel, headers, body and proxy
login), and each secret with its `is_verified`, or the kind of exception that ends the program.

With `--programs`, the real programs run instead of the probe, in every flow, also with a baseline, `-v`
and `-vv`. Then the exit status, everything printed and the baseline count too. Both use the real clock,
so times and signatures are left out; the probe compares those. At the end, both scan many files with
several workers, and a program that is killed must not leave `curl` behind.

Not compared, because no answer should depend on it: the `User-Agent`, the order and case of header
names, the headers of the `CONNECT` request other than its login, and how many connections are used.
"""
import argparse
import difflib
import gzip
import http.cookiejar
import inspect
import json
import multiprocessing
import os
import random
import re
import select
import shutil
import signal
import socket
import string
import subprocess
import sys
import tempfile
import time
import zlib
from collections import Counter
from pathlib import Path

import parity
import verify_jail
from detect_secrets.filters import wordlist
from refenv import BUILD
from refenv import build
from refenv import CACHE
from refenv import check_reference
from refenv import in_group
from refenv import MAC
from refenv import PATH
from refenv import ROOT
from refenv import SYSTEM_PYTHON
from verify_server import make_certificates
from verify_server import Reply
from verify_server import Server

PROFILE = 'extras' if wordlist.is_feature_enabled() else 'plain'
# Seconds for one program on one case. The server gives up on a silent client after 20.
PATIENCE = 60
# Hash seeds to try before a difference counts.
ORDERS = 400
CERTIFICATES = CACHE / 'verify-certificates'
JAIL = [sys.executable, str(ROOT / 'tools/verify_jail.py')]
BASELINE = 'known.json'
SAMPLES = ROOT / 'tools/python_samples'
PROGRAMS = {
    'plain': {'detect-secrets': 'detect_secrets.main', 'detect-secrets-hook': 'detect_secrets.pre_commit_hook.main'},
    'extras': {'detect-secrets': 'detect_secrets.extras.main', 'detect-secrets-hook': 'detect_secrets.extras_hook.main'},
}
GENERATED = re.compile(r'("generated_at": ")[^"]*(")')
PLUGINS = [
    'AWSKeyDetector', 'CloudantDetector', 'IbmCloudIamDetector', 'IbmCosHmacDetector', 'MailchimpDetector',
    'SlackDetector', 'SoftlayerDetector', 'StripeDetector', 'TelegramBotTokenDetector',
]
SILENT = ['GitHubTokenDetector', 'KeywordDetector', 'BasicAuthDetector', 'JwtTokenDetector']
HEX = '0123456789abcdef'
LOWER = string.ascii_lowercase
WORDS = string.ascii_letters + string.digits


# Lines

def some(rng, letters: str, n: int) -> str:
    return ''.join(rng.choice(letters) for _ in range(n))


def aws(rng) -> list:
    key = rng.choice(['AKIA', 'ASIA', 'ABIA', 'ACCA', 'A3T' + rng.choice('AZ09')]) + some(rng, string.ascii_uppercase + '234567', 16)
    secret = some(rng, WORDS + '+/', 40)
    mark = rng.choice(['"', "'", ''])
    near = [
        rng.choice(['secret', 'aws_secret_access_key', 'x', 'pw']) + rng.choice([' = ', '=', ' =', ', ', '(', ': '])
        + f'{mark}{some(rng, WORDS + "+/=", rng.choice([40, 40, 40, 39, 41, 80]))}{mark}' + rng.choice(['', ')', ','])
        for _ in range(rng.choice([0, 1, 1, 1, 2, 3]))
    ]
    line = rng.choice([
        f'aws_access_key_id = {key}', f'k = "{key}"', f'call({key}, {secret})', f'{key} {key}',
        f'aws_secret_access_key = "{secret}"', f'aws token \'{secret}\' {key}', f'AWS_KEY="{key}" AWS_PASS="{secret}"',
        f'{key.lower()}', f'k = "{key}{some(rng, "AB12", 3)}"', f'"{secret}" "{key}", "{secret}"',
    ])
    return [line, *near]


def cloudant(rng) -> list:
    secret = rng.choice([some(rng, HEX, 64), some(rng, LOWER, 24), some(rng, HEX.upper(), 64)])
    account = rng.choice([some(rng, LOWER, 8), some(rng, LOWER + '-_', 9), 'Upper' + some(rng, WORDS, 3), some(rng, LOWER, 64), 'a%41'])
    login = rng.choice([account, some(rng, LOWER, 6)])
    near = [rng.choice([
        f'cloudant_username = {account}', f'cl_host: "{account}"', f"'clou-account' => '{account}'", f'CLOUDANT_USER={account}',
        f'https://{account}.cloudant.com/db', f'http://u:p%40@{account}.cloudant.com', 'cloudant_id = \u017fub', 'cl_name = \u00e9t\u00e9',
    ]) for _ in range(rng.choice([0, 1, 1, 2]))]
    line = rng.choice([
        f'cloudant_password = "{secret}"', f'cl-api-key: {secret}', f"cloudant['token'] = '{secret}'",
        f'https://{login}:{secret}@{account}.cloudant.com', f'CLOUDANT_PW := "{secret}"',
        f'cl_key={secret} https://{login}:{secret}@{account}.cloudant.com', f'cloudant_pass = {secret} cl_pw = {secret}',
    ])
    if rng.random() < 0.04:
        line = f'cloudant_password = "{some(rng, LOWER, 23)}{rng.choice(["\u017f", "\u212a", "\u0131"])}"'
    return [line, *near]


def iam(rng) -> list:
    secret = some(rng, WORDS + '-_', 44)
    return [rng.choice([
        f'ibm_cloud_iam_api_key = "{secret}"', f'ibm-key: {secret}', f'password = "{secret}"', f"'iam_token' => '{secret}'",
        f'cloud_pwd={secret} ibm_pass = {secret}', f'apikey:{secret}',
    ])]


def cos(rng) -> list:
    secret = some(rng, HEX, 48)
    near = [
        rng.choice(['cos_hmac_access_key_id = ', 'access_key_id: ', 'ibm_cos_access_key=', '"cos-key-id": ', 'ACCESS_KEY='])
        + rng.choice(['"{}"', '{}', "'{}'"]).format(some(rng, rng.choice([HEX, HEX.upper()]), rng.choice([32, 32, 32, 31, 64])))
        for _ in range(rng.choice([0, 1, 1, 2, 3]))
    ]
    return [rng.choice([
        f'cos_hmac_secret_access_key = "{secret}"', f'secret_key: {secret}', f"ibm-cos-secret-key => '{secret}'",
        f'SECRET_ACCESS_KEY={secret.upper()}',
    ]), *near]


def mailchimp(rng) -> list:
    secret = f'{some(rng, LOWER + "0123456789", 32)}-us{rng.choice(["1", "20", "05", "123"])}'
    return [rng.choice(['key = "{0}"', '{0} {0}', 'MAILCHIMP={0}', 'a{0}']).format(secret)]


def slack(rng) -> list:
    if rng.random() < 0.5:
        digits = '-'.join(some(rng, string.digits, rng.randrange(1, 12)) for _ in range(rng.randrange(1, 4)))
        secret = f'{rng.choice(["xox", "xox", "XOX", "xoX"])}{rng.choice("abposr")}-{digits}-{some(rng, LOWER + string.digits, 24)}'
        if rng.random() < 0.05:
            secret += rng.choice('\u017f\u212a\u0131')
    else:
        base = rng.choice(['https://hooks.slack.com/services'] * 4 + ['HTTPS://Hooks.Slack.com/services'])
        letter = rng.choice('TTTTTt')
        secret = f'{base}/{letter}{some(rng, WORDS + "_", 8)}/B{some(rng, WORDS, 8)}/{some(rng, WORDS, 24)}'
        if rng.random() < 0.05:
            secret += rng.choice('\u017f\u212a')
    return [rng.choice(['slack = "{0}"', '{0}', 'token: {0} # {0}', "url='{0}'"]).format(secret)]


def softlayer(rng) -> list:
    secret = some(rng, LOWER + string.digits, 64)
    near = [
        rng.choice(['softlayer_username = ', 'sl-user: ', 'SL_ID=', 'softlayer_api_name = '])
        + rng.choice(['{}', '"{}"']).format(rng.choice(['bob', 'a.b@c-d', 'x', 'caf\u00e9', '\u65e5\u672c', 'u_1', 'SL123']))
        for _ in range(rng.choice([0, 1, 1, 1, 2]))
    ]
    return [rng.choice([
        f'softlayer_api_key = "{secret}"', f'sl_password: {secret}', f'https://api.softlayer.com/soap/v3/{secret}',
        f'http://api.softlayer.com/soap/v3.1/{secret} sl-key={secret}', f'SL_TOKEN={secret.upper()}',
    ]), *near]


def stripe(rng) -> list:
    secret = rng.choice(['rk', 'rk', 'sk']) + '_live_' + some(rng, WORDS, 24)
    return [rng.choice(['stripe = "{0}"', '{0}', '{0}, {0}', 'x{0}yz']).format(secret)]


def telegram(rng) -> list:
    return [some(rng, string.digits, rng.choice([8, 9, 10])) + ':' + some(rng, WORDS + '-_', 35)]


def silent(rng) -> list:
    return [rng.choice([
        f'gh{rng.choice("pousr")}_{some(rng, WORDS, 36)}', f'password = "{some(rng, WORDS, 12)}"', f'https://u:{some(rng, WORDS, 9)}@h.test',
        f'k = "{some(rng, WORDS, 40)}"',
    ])]


MAKERS = dict(zip(PLUGINS, [aws, cloudant, iam, cos, mailchimp, slack, softlayer, stripe, telegram]))
FILLER = ['', 'x = 1', '# a comment', 'def f():', '    return 2  ', 'caf\u00e9', '- item', 'a: b', '[section]', '\tt']


def surround(rng, group: list) -> tuple:
    """The lines of a group and where the first one is."""
    first, *near = group
    lines = [first]
    for line in near:
        gap = [rng.choice(FILLER) for _ in range(rng.choice([0, 0, 0, 1, 3, 4, 5, 6]))]
        lines = [line, *gap, *lines] if rng.random() < 0.5 else [*lines, *gap, line]
    return lines, lines.index(first)


# Answers

TRUTHS = ['true', 'false', '0', '1', '""', '"x"', 'null', '[]', '[0]', '{}', '{"a": 1}', '-0.0', '0.1', 'NaN', '1e999', '0e5']


def slack_body(rng) -> bytes:
    kind = rng.random()
    if kind < 0.35:
        text = '{"ok": %s, "error": "caf\u00e9 \\u00e9"}' % rng.choice(TRUTHS)
    elif kind < 0.65:
        text = rng.choice(['missing_text_or_fallback_or_attachments', 'no_text'] * 3 + ['no_text\n', 'No_text', ' no_text', 'invalid_token', 'no_text\u00e9'])
    elif kind < 0.8:
        text = rng.choice(['{}', '[]', '"ok"', 'null', '1', '', ' ', '{"ok": true', '{"ok": true}}', '{"ok": false, "ok": true}', '["ok"]',
                           '{"OK": true}', "{'ok': true}", '{"ok": tru}', '{"ok": 1' + '0' * 4300 + '}', '\t{"ok"\n:true}\r\n',
                           '{"ok": "\n"}', '{"ok": "\\ud800"}', '[' * 1500 + ']' * 1500, '\ufeff{"ok": true}', '\x00', '{"ok": Infinity}'])
    else:
        text = '{"ok": %s}' % rng.choice(TRUTHS)
    code = rng.choice(['utf-8'] * 12 + ['utf-8-sig', 'utf-16', 'utf-16-le', 'utf-16-be', 'utf-32', 'utf-32-le', 'utf-32-be', 'latin-1'])
    return text.encode(code, 'replace')


TYPES = [
    'application/json', 'application/json; charset=utf-8', 'text/html', 'text/plain; charset=UTF-8', 'text/html; charset="iso-8859-1"',
    'text/plain;charset=nonsense', 'application/json; charset=', 'application/octet-stream', 'text/plain; charset=us-ascii', '',
    'application/json; charset', 'text/plain; charset=utf-16', "application/json; Charset='utf-8'", 'text/plain; charset=cp1252',
]


def pack(rng, body: bytes) -> tuple:
    """A `Content-Encoding`, perhaps a lie, and the packed body."""
    name = rng.choice(['gzip', 'deflate', 'x-gzip', 'GZIP', 'gzip, deflate', 'br', 'identity', 'raw deflate', 'gzip twice', ' gzip'])
    raw = zlib.compressobj(wbits=-15)
    packed = {
        'gzip': lambda: gzip.compress(body), 'deflate': lambda: zlib.compress(body), 'x-gzip': lambda: gzip.compress(body),
        'GZIP': lambda: gzip.compress(body), 'gzip, deflate': lambda: zlib.compress(gzip.compress(body)),
        'raw deflate': lambda: raw.compress(body) + raw.flush(),
        'gzip twice': lambda: gzip.compress(body[:3]) + gzip.compress(body[3:]), ' gzip': lambda: gzip.compress(body),
    }.get(name, lambda: body)()
    name = {'raw deflate': 'deflate', 'gzip twice': 'gzip'}.get(name, name)
    spoil = rng.random()
    if spoil < 0.08:
        packed = packed[:rng.randrange(len(packed) + 1)]
    elif spoil < 0.16 and packed:
        at = rng.randrange(len(packed))
        packed = packed[:at] + bytes([packed[at] ^ (1 << rng.randrange(8))]) + packed[at + 1:]
    elif spoil < 0.2:
        packed = body
    elif spoil < 0.24:
        packed += rng.choice([b'\0' * 9, b'junk', b'\x1f\x8b'])
    return name, packed


PLACES = [
    'https://example.test/x', 'http://example.test/x', 'https://a.example.test', '/other', '/', 'relative/path', '../up', '?q=1', '',
    '#top', '//example.test/two//slashes', 'https://slack.com/api/auth.test?x=1#f', 'https://hooks.slack.com/x', 'https://api.stripe.com/v2',
    'https://api.stripe.com:443/v2', 'http://api.stripe.com/', 'https://api.stripe.com:8443/', 'https://api.telegram.org/a b"c\\d',
    'https://user:pw@example.test/', 'https://example.test:99999/', 'https://example.test:x/', 'ftp://example.test/', 'mailto:a@b',
    'HTTPS://EXAMPLE.TEST/UP', '/caf\u00e9', '/%7Euser/%zz/%41', '/a;b=c?d=%20&e=\'#g', './/a/../b/./c', 'https://sts.amazonaws.com/', '/x[y]{z}|^`',
    'https://acc.cloudant.com/', 'http://[::1', 'https://', 'http:///x', 'https:/one', 'x:y', 'https://exam_ple.test/', 'https://a..example.test/',
    'https://' + 'a' * 64 + '.example.test/', '/' + 'long/' * 300, 'https://example.test?q', 'https://us1.api.mailchimp.com/3.0', '%2F', ':', '/\ta',
    'http://127.0.0.1:{port}/direct', 'https://127.0.0.1:{port}/direct',
]


def cookie(rng) -> str:
    name = rng.choice(['a', 'b', 'c', 'a', 'x y', ''])
    value = rng.choice(['=1', '=2', '=', '', '="q"', '=" \\"z\\" "', '=a=b', '= spaced ', '=\u00e9'])
    return name + value + ''.join(rng.choice([
        '; Path=/', '; path=/other', '; Path=/api', '; Path', '; Path=', '; Domain=example.test', '; Domain=.slack.com', '; domain=slack.com',
        '; Domain=com', '; Domain=other.test', '; Domain', '; Domain=amazonaws.com', '; Secure', '; HttpOnly', '; Max-Age=0', '; Max-Age=60', '; Max-Age=-1',
        '; max-age=x', '; Expires=Wed, 09 Feb 1994 22:23:32 GMT', '; Expires=Wed, 09-Feb-2094 22:23:32 GMT', '; Expires=never', '; Version=1', '; Version=0', '; Version', '; version="1"', '; Version=2',
        '; SameSite=Lax', ';', '; Expires="Wednesday, 09-Feb-70 22:23:32 GMT"', '; Domain=', '; expires=Wed, 09 Feb 2061 22:23:32',
    ]) for _ in range(rng.choice([0, 0, 1, 1, 2, 3])))


def answer(rng, port: int, wild: bool, faulty: bool) -> Reply:
    """One answer. Unless `wild`, an ordinary one."""
    if faulty and wild and rng.random() < 0.3:
        fault = rng.choice(['refuse', 'hang up', 'expired', 'wrong', 'untrusted', 'drop'])
        raw = rng.choice([
            b'HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 2\r\n\r\nno', b'HTTP/1.1 502 Bad\r\n\r\n', b'nonsense\r\n\r\n',
            b'HTTP/1.1 302 Found\r\nLocation: https://example.test/\r\n\r\n', b'HTTP/1.1 201 Fine\r\n\r\n',
        ][:4])
        return Reply(raw, fault=fault)
    status = rng.choice([200] * 8 + [403] * 5 + [401, 401, 404, 400, 429, 500, 503, 201, 202, 206])
    if wild and rng.random() < 0.08:
        status = rng.choice([204, 304, 300, 305, 306, 999, 600, 226, 299, 205, 101, 103])
    headers = []
    moves = wild and rng.random() < 0.35
    if moves:
        status = rng.choice([301, 302, 303, 307, 308])
        place = rng.choice(PLACES).replace('{port}', str(port))
        if rng.random() < 0.97:
            headers.append(rng.choice([b'Location: ', b'location: ', b'LOCATION:']) + place.encode('latin-1' if rng.random() < 0.1 else 'utf-8'))
    if wild and rng.random() < 0.5:
        for _ in range(rng.choice([1, 1, 2, 4])):
            headers.append(f'Set-Cookie: {cookie(rng)}'.encode('latin-1'))
    kind = rng.choice(TYPES)
    if kind:
        headers.append(f'Content-Type: {kind}'.encode())
    body = slack_body(rng)
    if wild and rng.random() < 0.3:
        name, body = pack(rng, body)
        headers.append(f'Content-Encoding: {name}'.encode())
    keep = True
    polite = True
    shape = rng.random() if wild else 0
    if status in (204, 304, 101, 103):
        body = b''
        shape = 0.95 if status in (101, 103) else 0
    if shape < 0.5:
        headers.append(b'Content-Length: %d' % len(body))
    elif shape < 0.65:
        parts = [body[i:i + 7] for i in range(0, len(body), 7)]
        body = b''.join(b'%x%s\r\n%s\r\n' % (len(p), rng.choice([b'', b';ext=1']), p) for p in parts) + b'0\r\n\r\n'
        headers.append(b'Transfer-Encoding: chunked')
    elif shape < 0.7:
        body = b'%x\r\n%s\r\n' % (len(body), body) + rng.choice([b'', b'zz\r\n\r\n', b'0\r\n', b'5\r\nab'])
        headers.append(b'Transfer-Encoding: chunked')
        keep = False
    elif shape < 0.78:
        headers.append(b'Content-Length: %d' % (len(body) + 5))
        keep = False
    elif shape < 0.82:
        headers.append(rng.choice([b'Content-Length: x', b'Content-Length: -1', b'Content-Length:']))
        keep = False
    else:
        keep = False
        polite = rng.random() < 0.7
    if wild and rng.random() < 0.05:
        headers += [b'X-%d: y' % i for i in range(rng.choice([80, 97, 98, 99, 100, 101, 120]) - len(headers))]
    if wild and rng.random() < 0.05:
        headers.insert(rng.randrange(len(headers) + 1), rng.choice([b'no colon', b' folded', b'X-Empty:', b'X-Long: ' + b'a' * rng.choice([60000, 66000]), b': nameless', b'Bad Name: 1']))
    line = b'HTTP/1.1 %d %s' % (status, rng.choice([b'OK', b'', b'Not So Fast', b'\xe9']))
    if wild and rng.random() < 0.04:
        line = rng.choice([b'HTTP/1.0 200 OK', b'HTTP/1.1 200', b'200 OK', b'ICY 200 OK', b'HTTP/1.1 20 OK', b'HTTP/1.1 2000 OK', b'HTTP/2.0 200 OK',
                           b'HTTP/1.1 abc', b'', b'HTTP/1.9 200 OK', b'HTTP/1.1\t200 OK', b'HTTP/1.1 0200 OK', b'HTTP/1.1  200 OK', b'http/1.1 200 OK', b'HTTP/1.1 099 X', b'HTTP/3 200 OK'])
        keep = False
    if not keep and rng.random() < 0.5:
        headers.append(b'Connection: close')
    raw = b'\r\n'.join([line, *headers, b'', b'']) + body
    if wild and rng.random() < 0.06:
        raw = rng.choice([b'HTTP/1.1 100 Continue\r\n\r\n', b'HTTP/1.1 100 Continue\r\nX: y\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n']) + raw
    if wild and rng.random() < 0.03:
        # Between two lines of the head, or anywhere in the body. curl drops half a line.
        ends = [m.end() for m in re.finditer(rb'\r\n', raw[:raw.rfind(b'\r\n\r\n') + 2])]
        raw = raw[:rng.choice([*ends, rng.randrange(raw.rfind(b'\r\n\r\n') + 4, len(raw) + 1)])]
        keep = False
    return Reply(raw, keep=keep, polite=polite)


STOPS = ['https://example.test/api/x', 'http://example.test/api', 'https://a.example.test/', 'http://example.test/other', '/other/y', '/', 'https://slack.com/api/z', 'http://slack.com/']


BAD_STOPS = ['http://[::1', 'https://example.test:99999/', 'https://example.test:x/', 'https://', 'x:y', 'https://a..example.test/', 'https://[::1]x/']


def trip(rng, places=STOPS) -> Reply:
    """A redirect that sets cookies."""
    head = [b'HTTP/1.1 %d Go on' % rng.choice([301, 302, 303, 307, 308]), b'Location: ' + rng.choice(places).encode()]
    head += [f'Set-Cookie: {cookie(rng)}'.encode('latin-1') for _ in range(rng.choice([1, 2]))]
    return Reply(b'\r\n'.join([*head, b'Content-Length: 0', b'', b'']), keep=True)


CODINGS = [
    'chunked', 'chunked', 'chunked', 'Chunked', '\tchunked ', 'chunked\r\n folded', 'chunked\r\n folded', 'chunked\r\n ', '\r\n chunked', 'x,\r\n chunked',
    'gzip, chunked', 'chunked, gzip', 'chunkedx', 'x chunked', 'chunked;q=1', '"chunked"', 'identity', 'x', '', 'x\r\n y',
    'chunked\r\nTransfer-Encoding: x', 'x\r\nTransfer-Encoding: chunked', 'chunked\r\nTransfer-Encoding: chunked\r\n folded',
]


def frame(rng, reply: Reply) -> None:
    """Makes it hard to tell where the body ends. curl and Python don't always agree."""
    head, _, _ = reply.raw.partition(b'\r\n\r\n')
    lines = [x for x in re.sub(rb'\r\n[ \t]', b' ', head).split(b'\r\n') if not re.match(rb'(?i)(content-(length|encoding)|transfer-encoding|connection):', x)]
    text = slack_body(rng)
    size = rng.choice([b'%x', b'%x', b'%x', b'%X', b'00%x', b' %x', b'%x ', b'+%x', b'0x%x', b'0%x_0', b'%xg', b'%x;a=b', b'%x\xa0', b'-%x', b'00000000000000000%x']) % len(text)
    end = rng.choice([b'0\r\n\r\n'] * 3 + [b'', b'zz\r\n\r\n', b'0', b'0\r\n', b'0\r\nA: b\r\n\r\n', b'0\r\n\r\nmore', b'5\r\nab', b'\r\n', b'-0\r\n\r\n', b'0x0\r\n\r\n'])
    body = rng.choice([size + b'\r\n' + text + rng.choice([b'\r\n'] * 5 + [b'\n', b'ab', b'']) + end] * 5 + [text, b''])
    coding = [b'Transfer-Encoding: ' + rng.choice(CODINGS).encode()] if rng.random() < 0.9 else []
    length = [b'Content-Length: ' + rng.choice([
        b'%d' % len(body), b'%d' % (len(body) + 3), b'%d' % max(0, len(body) - 3), b'%d\r\n ' % len(body), b'\r\n %d' % len(body), b'%d\r\n 1' % len(body),
    ])] if not coding or rng.random() < 0.35 else []
    lines += rng.choice([coding + length, length + coding])
    reply.raw = b'\r\n'.join([*lines, b'', b'']) + body
    reply.keep = False
    if rng.random() < 0.4:
        reply.pause = rng.randrange(len(reply.raw) - len(body), len(reply.raw) + 1)


def script(seed: int, port: int, wildness: float):
    ready = {}
    rng = random.Random(f'{seed} trip')
    # A connection's fault strikes only a client that opens one, so with faults every reply ends its connection.
    faulty = rng.random() < 0.35
    stops = rng.choice([2, 3, 4, 6, 29, 30, 31, 32]) if wildness and not faulty and rng.random() < 0.2 else 0

    def reply(i: int) -> Reply:
        if i < stops:
            return trip(random.Random(f'{seed} stop {i}'))
        if i == stops >= 29 and random.Random(f'{seed} end').random() < 0.5:
            return trip(random.Random(f'{seed} stop {i}'), BAD_STOPS)
        if i not in ready:
            rng = random.Random(f'{seed} answer {i}')
            ready[i] = answer(rng, port, rng.random() < wildness and i < 40, faulty)
            rng = random.Random(f'{seed} frame {i}')
            if i < 40 and not ready[i].fault and rng.random() < wildness / 4:
                frame(rng, ready[i])
            if faulty:
                ready[i].keep = False
            # Without a warning, the reference may or may not notice in time that the connection is gone.
            if not ready[i].keep and re.search(rb'\r\n(Content-Length|Transfer-Encoding):', ready[i].raw):
                ready[i].raw = re.sub(rb'^((?:HTTP/1.1 100.*?\r\n\r\n)*[^\r]*\r\n)', rb'\1Connection: close\r\n', ready[i].raw, count=1, flags=re.S)
        return ready[i]

    return reply


# Environments

def netrc(rng, folder: Path) -> str:
    entries = [rng.choice([
        'machine {} login {} password {}\n', 'machine {}\n\tlogin {}\n\tpassword {}\n', 'machine {} user {} password "{}"\n',
        'machine {} login {} # comment\npassword {}\n', 'machine {} account {} password {}\n', 'machine {} login "{}" password {}\n#x\n# y z\n',
        'machine {} password {}{}\n',
    ]).format(rng.choice([
        'api.stripe.com', 'slack.com', 'example.test', 'api.softlayer.com', 'sts.amazonaws.com', 'api.telegram.org', 'iam.cloud.ibm.com', 'a.example.test',
        '127.0.0.1',
    ]), rng.choice(['me', 'caf\u00e9', 'a:b']), rng.choice(['pw', 'p\\w', '\u65e5'] if rng.random() < 0.1 else ['pw', 'p\\"w']))
        for _ in range(rng.choice([1, 2, 4]))]
    if rng.random() < 0.2:
        entries.append(rng.choice(['default login d password e\n', 'default\nlogin d\n', 'default']))
    if rng.random() < 0.15:
        entries.insert(rng.randrange(len(entries) + 1), rng.choice(['bad token\n', 'macdef init\ncd /\n\n', 'macdef x\ny', '# note\n', '#\n', 'machine', 'login x\n']))
    return ''.join(entries)


def environment(rng, folder: Path, port: int) -> dict:
    ours = f'http://127.0.0.1:{port}'
    env = {
        'PATH': PATH, 'HOME': str(folder / 'home'), 'LANG': 'C.UTF-8', 'HTTP_PROXY': ours, 'HTTPS_PROXY': ours,
        'REQUESTS_CA_BUNDLE': str(CERTIFICATES / 'ca.pem'),
    }
    (folder / 'home').mkdir()
    if rng.random() < 0.55:
        return env
    if rng.random() < 0.5:
        for name in ('HTTP_PROXY', 'HTTPS_PROXY'):
            if rng.random() < 0.5:
                env[name] = rng.choice([
                    f'http://user:p%40ss@127.0.0.1:{port}', f'127.0.0.1:{port}', f'https://127.0.0.1:{port}', f'http://127.0.0.1:{port}/path', f'HTTP://127.0.0.1:{port}',
                    f'https://u:p@127.0.0.1:{port}', f'http://user@127.0.0.1:{port}', f'http://:pw@127.0.0.1:{port}', f'http://u:@127.0.0.1:{port}', f'//127.0.0.1:{port}',
                    f'socks5://127.0.0.1:{port}', 'http://', 'http://127.0.0.1:x', '', 'http:127.0.0.1', f'http://127.0.0.1:{port}?q', f'http://u:caf\u00e9@127.0.0.1:{port}',
                    'http://127.0.0.1:99999', 'http://nowhere.test:1', f'ftp://127.0.0.1:{port}', f'http://a@b:c@127.0.0.1:{port}', 'http://[::1', 'http://127.0.0.1', '127.0.0.1',
                ])
    if rng.random() < 0.2:
        value = env.pop('HTTPS_PROXY')
        env[rng.choice(['https_proxy', 'ALL_PROXY', 'all_proxy', 'Https_Proxy', 'NOTHING'])] = value
    if rng.random() < 0.1:
        env['https_proxy'] = rng.choice(['', ours])
    if rng.random() < 0.05:
        env['REQUEST_METHOD'] = 'GET'
    if rng.random() < 0.4:
        env[rng.choice(['NO_PROXY', 'no_proxy'])] = rng.choice([
            '127.0.0.1', 'localhost,127.0.0.1', '*', 'stripe.com', '.slack.com, example.test', 'amazonaws.com:443', '127.0.0.0/8', 'API.STRIPE.COM', 'm',
            '', ',', 'xslack.com', '127.0.0.1/32', f'127.0.0.1:{port}', '10.0.0.0/8', ' slack.com ', '..slack.com', '127.0.0.0/33', '127.0.0.0/x',
        ])
    if rng.random() < 0.3:
        text = netrc(rng, folder)
        name = rng.choice(['.netrc', '.netrc', '_netrc', 'elsewhere'])
        (folder / 'home' / name).write_text(text)
        if name == 'elsewhere':
            env['NETRC'] = rng.choice([str(folder / 'home/elsewhere'), '~/elsewhere', '/nowhere'])
    if rng.random() < 0.15:
        bundle = env.pop('REQUESTS_CA_BUNDLE')
        kind = rng.choice(['none', 'curl', 'missing', 'other', 'empty', 'folder', 'garbage'])
        (folder / 'garbage.pem').write_text('no certificate')
        env.update({
            'none': {}, 'curl': {'CURL_CA_BUNDLE': bundle}, 'missing': {'REQUESTS_CA_BUNDLE': '/nowhere/ca.pem', 'CURL_CA_BUNDLE': bundle},
            'other': {'REQUESTS_CA_BUNDLE': str(CERTIFICATES / 'other-ca.pem')}, 'empty': {'REQUESTS_CA_BUNDLE': '', 'CURL_CA_BUNDLE': bundle},
            'folder': {'REQUESTS_CA_BUNDLE': str(folder / 'home')}, 'garbage': {'REQUESTS_CA_BUNDLE': str(folder / 'garbage.pem')},
        }[kind])
    return env


# Cases

def make(seed: int, folder: Path, port: int, only: str) -> dict:
    rng = random.Random(seed)
    mode = only or rng.choice(['line'] * 10 + ['file'] * 5 + ['hook', 'hook', 'allowed', 'allowed', 'string', 'string', 'string'])
    job = {
        'seed': seed, 'mode': mode, 'folder': str(folder), 'now': rng.choice([0, 951782400, 1582934399, 1700000000, 4102444799, rng.randrange(2**32)]),
        'level': rng.choice(['2'] * 5 + ['3'] * 4 + ['1', '1', 'off']), 'env': environment(rng, folder, port), 'files': [],
        'wildness': rng.choice([0, 0, 0.3, 0.8]),
    }
    if rng.random() < 0.05:
        job['level'] = rng.choice(['missing', '2.0', 'true', '0', '4', '"3"', 'null', '[]', 'false', '2.5'])
    if 'garbage' in job['env'].get('REQUESTS_CA_BUNDLE', ''):
        # Python notices before it connects and curl after that, so a fault would strike only one of them.
        job['wildness'] = 0
    if mode == 'line':
        job['plugin'] = rng.choice(PLUGINS * 8 + SILENT)
        lines, job['at'] = surround(rng, MAKERS.get(job['plugin'], silent)(rng))
        write(job, folder, 'one.txt', lines)
    elif mode == 'string':
        job['text'] = rng.choice([' ', '; ']).join(rng.choice([*MAKERS.values(), silent])(rng)[0] for _ in range(rng.choice([1, 1, 1, 2])))
        if rng.random() < 0.15:
            job['text'] += ' # pragma: allowlist secret'
    else:
        for i in range(rng.choice([1, 1, 2, 3])):
            lines = []
            for _ in range(rng.choice([1, 1, 2, 3])):
                group, at = surround(rng, rng.choice([*MAKERS.values(), silent])(rng))
                if rng.random() < (0.7 if mode == 'allowed' else 0.1):
                    group[at] += rng.choice(['  # pragma: allowlist secret', ' // pragma: allowlist secret'])
                lines += group + [rng.choice(FILLER)] * rng.choice([0, 1, 6])
            write(job, folder, f'f{i}{rng.choice([".txt", ".py", ".ini", ".yaml", ".json", ".env", ""])}', lines)
    return job


def make_program(seed: int, folder: Path, port: int, only: str) -> dict:
    """A command line of one of the real programs."""
    rng = random.Random(f'{seed} program')
    flow = only or rng.choice(['file', 'file', 'hook', 'hook', 'allowed', 'string'])
    job = make(seed, folder, port, flow)
    level = rng.choice([[]] * 5 + [['--only-verified']] * 4 + [['--no-verify']])
    loud = rng.choice([[], [], ['-v'], ['-vv']])
    if rng.random() < 0.15:
        level = level + ['--disable-filter', rng.choice([
            'detect_secrets.filters.allowlist.is_line_allowlisted', 'detect_secrets.filters.heuristic.is_sequential_string',
            'detect_secrets.filters.heuristic.is_templated_secret'])]
    if rng.random() < 0.1:
        level = level + ['--exclude-secrets', rng.choice(['[0-9]{3}', '^s', '('])]
    job['program'] = 'detect-secrets'
    if flow == 'hook':
        job['program'] = 'detect-secrets-hook'
        job['argv'] = [*loud, *level, *rng.choice([[], ['--json']])]
    else:
        more = {'allowed': ['--only-allowlisted'], 'string': ['--string', job.get('text', '')], 'file': rng.choice([[], [], ['--slim']])}[flow]
        job['argv'] = ['-c', '1', *loud, 'scan', *level, *more]
    if flow in ('file', 'hook') and '--slim' not in job['argv'] and rng.random() < 0.4:
        job['baseline'] = rng.random()
        job['argv'] += ['--baseline', BASELINE]
    job['argv'] += job['files']
    return job


def add_custom(job: dict, folder: Path, always: bool) -> None:
    """Custom code, next to which built-in plugins still verify what they find."""
    rng = random.Random(f'{job["seed"]} custom')
    if not always and rng.random() > 0.15:
        return
    options = []
    for name in rng.choice([['simple'], ['verified'], ['several'], [], ['simple', 'verified'], ['inherits'], ['inherits', 'several']]):
        options += ['-p', str(SAMPLES / f'{name}.py')]
    for name in rng.sample(['by_secret', 'by_line', 'by_context', 'by_secret_context', 'type_error', 'by_all'], rng.choice([0, 1, 2]) if options else 1):
        options += ['-f', f'{SAMPLES}/acme_filters.py::{name}']
    job['argv'] += options
    job['custom'] = True
    # Without third-party packages, so the port can't lean on any.
    python = folder / 'python'
    python.write_text(f'#!/bin/sh\nexec {SYSTEM_PYTHON} -S "$@"\n')
    python.chmod(0o755)
    job['env']['DETECT_SECRETS_PYTHON'] = str(python)
    # Python runs on both sides, so both can have the same order in their sets.
    job['env'].update(PYTHONHASHSEED='1', DS_TRACE=str(folder / 'trace'), PYTHONPATH=str(SAMPLES))


def write(job: dict, folder: Path, name: str, lines: list) -> None:
    (folder / name).write_text('\n'.join(lines) + '\n', 'utf-8')
    job['files'].append(name)


def without_time(text: str) -> str:
    text = re.sub(r'(Credential=\w+/)\d{8}', r'\1DAY', text)
    return re.sub(r'(Signature=)[0-9a-f]{64}$', r'\1SIGNED', text)


def tidy(log: list, real_clock: bool = False) -> list:
    out = []
    for entry in log:
        # The client saw a certificate it didn't like. The server may notice too late, and the port doesn't
        # even try a host with an underscore, which no public certificate can cover.
        if 'left' in entry:
            continue
        entry = dict(entry)
        if 'headers' in entry:
            entry['headers'] = sorted([k.lower(), v] for k, v in entry['headers'] if k.lower() != 'user-agent')
            if real_clock:
                entry['headers'] = [[k, 'TIME' if k == 'x-amz-date' else without_time(v)] for k, v in entry['headers']]
        out.append(entry)
    return out


class Worker:
    def __init__(self, program: Path, programs: bool = False, custom: bool = False):
        self.custom = custom
        self.program = str(program)
        self.programs = programs
        self.server = Server(CERTIFICATES)
        self.jail = [*JAIL, str(self.server.port)]
        self.references = {}

    def start_reference(self, order: int) -> None:
        self.references[order] = subprocess.Popen(
            [*self.jail, sys.executable, str(ROOT / 'tools/verify_reference.py')], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, start_new_session=True,
            env={**os.environ, 'PYTHONHASHSEED': str(order)})

    def ask_reference(self, job: dict, order: int = 0) -> dict:
        if order not in self.references:
            self.start_reference(order)
        reference = self.references[order]
        reference.stdin.write(json.dumps(job) + '\n')
        reference.stdin.flush()
        if not select.select([reference.stdout], [], [], PATIENCE)[0]:
            os.killpg(reference.pid, signal.SIGKILL)
            reference.wait()
            del self.references[order]
            return {'hung': True}
        return json.loads(reference.stdout.readline())

    def ask_program(self, job: dict) -> dict:
        try:
            done = subprocess.run([*self.jail, str(BUILD / PROFILE / job['program']), *job['argv']], cwd=job['folder'],
                                  env=job['env'], capture_output=True, timeout=PATIENCE)
        except subprocess.TimeoutExpired:
            return {'hung': True}
        out, err = (GENERATED.sub(r'\1\2', s.decode('utf-8', 'replace')) for s in (done.stdout, done.stderr))
        whole = err
        answer = {'status': done.returncode, 'stdout': out, 'stderr': err}
        if done.returncode == 70:
            return {'refused': err.splitlines()[-1]}
        if 'custom' in job:
            # Where in the custom code it happened.
            err = re.sub(r'(?<=\n)(?:  .*\n)+\Z', '', err)
        last = re.search(r'^detect-secrets(?:-hook)?: (?:\'[^\']*\': |"[^"]*": )?(?:[\w.]+\.)?(\w+)(?::.*)?\n\Z', err, re.M)
        if done.returncode == 1 and last:
            answer.update(stderr=err[:last.start()], crash=last[1], text=last[0], said=whole)
        return answer

    def ask_real_reference(self, job: dict, order: int = 0) -> dict:
        answer = self.ask_reference(job, order)
        for stream in ('stdout', 'stderr'):
            if stream in answer:
                answer[stream] = GENERATED.sub(r'\1\2', answer[stream])
        return answer

    def ask_port(self, job: dict) -> dict:
        args = {'line': lambda: [job['plugin'], str(job['at']), *job['files']], 'string': lambda: [job['text']]}.get(job['mode'], lambda: job['files'])()
        env = {**job['env'], 'VERIFY_NOW': str(job['now']), 'VERIFY_PROFILE': PROFILE}
        try:
            done = subprocess.run([*self.jail, self.program, job['level'], job['mode'], *args], cwd=job['folder'], env=env, capture_output=True,
                                  timeout=PATIENCE)
        except subprocess.TimeoutExpired:
            return {'hung': True}
        out, err = done.stdout.decode('utf-8', 'replace'), done.stderr.decode('utf-8', 'replace')
        if done.returncode in (1, 3):
            # Files that ended early come first.
            last = err[err.rfind('\ncrash: ') + 1:]
            said = re.sub(r'^crash: ', 'detect-secrets: ', err, flags=re.M) if done.returncode == 1 else ''
            return {'crash': last.split(': ', 1)[1].split(':')[0], 'text': err, 'said': said}
        if done.returncode == 70:
            return {'refused': err}
        if done.returncode:
            return {'broken': done.returncode, 'text': err}
        if job['mode'] == 'line':
            rows = [row.split(' ') for row in out.splitlines()]
            return {'result': sorted([h, v == 'true', k == 'true'] for h, v, k in rows)}
        return {'result': out if job['mode'] == 'string' else json.loads(out)}

    def compare(self, seed: int, only: str) -> dict:
        folder = Path(tempfile.mkdtemp(prefix='verify-', dir=CACHE))
        try:
            job = (make_program if self.programs else make)(seed, folder, self.server.port, only)
            ask_port, ask_reference = self.ask_port, self.ask_reference
            if self.programs:
                ask_port, ask_reference = self.ask_program, self.ask_real_reference
                if 'baseline' in job:
                    self.write_baseline(job, folder)
                add_custom(job, folder, self.custom)
            got = self.observe(job, ask_port)
            if 'custom' in job:
                return self.judge(job, *self.patiently(job, lambda job: ask_reference(job, 1)), got)
            want, hung = self.patiently(job, ask_reference)
            first = self.judge(job, want, hung, got)
            if first['kind'] != 'wrong' or 'hung' in want[0] or 'hung' in got[0]:
                return first
            # The original keeps a line's secrets in a set, so the order of two depends on the hash seed.
            for order in range(1, ORDERS):
                # If the original hung at first, no order lifts the strict rule for that.
                want, late = self.patiently(job, lambda job: ask_reference(job, order))
                again = self.judge(job, want, hung or late, got)
                if again['kind'] == 'same':
                    return {**again, 'reordered': True}
            return first
        finally:
            shutil.rmtree(folder)

    def patiently(self, job: dict, ask) -> tuple:
        """(what the original does, what it did before if it hung). It can hang by chance, see `parity.HANG_TRIES`."""
        want = first = self.observe(job, ask)
        for _ in range(parity.HANG_TRIES):
            if 'hung' in want[0]:
                want = self.observe(job, ask)
        return want, first if 'hung' in first[0] else None

    def observe(self, job: dict, ask) -> tuple:
        self.server.reset(script(job['seed'], self.server.port, job['wildness']))
        known = Path(job['folder'], BASELINE)
        before = known.read_text() if known.exists() else None
        answer = ask(job)
        if before is not None:
            answer['baseline'] = GENERATED.sub(r'\1\2', known.read_text())
            known.write_text(before)
        trace = Path(job['folder'], 'trace')
        if trace.exists():
            answer['trace'] = trace.read_text()
            trace.unlink()
        with self.server.lock:
            return answer, tidy(self.server.log, self.programs), self.server.connects

    def write_baseline(self, job: dict, folder: Path) -> None:
        """Some of the secrets are known already, perhaps on other lines or no longer there."""
        rng = random.Random(job['baseline'])
        answer = self.ask_reference({**job, 'program': 'detect-secrets', 'argv': ['-c', '1', 'scan', '--no-verify', *job['files']]})
        known = json.loads(answer['stdout'])
        for name in list(known['results']):
            known['results'][name] = [s for s in known['results'][name] if rng.random() < 0.7]
            for secret in known['results'][name]:
                if rng.random() < 0.2:
                    secret['line_number'] += 1
                if rng.random() < 0.2:
                    secret['is_verified'] = True
                if rng.random() < 0.1:
                    secret['hashed_secret'] = '0' * 40
            if not known['results'][name]:
                del known['results'][name]
        if rng.random() < 0.1:
            known['version'] = '1.4.0'
        if '--no-verify' not in job['argv']:
            known['filters_used'].append({'path': 'detect_secrets.filters.common.is_ignored_due_to_verification_policies', 'min_level': 2})
        (folder / BASELINE).write_text(json.dumps(known, indent=2) + '\n')

    def excused(self, job: dict, want: tuple, hung: tuple, got: tuple) -> bool:
        """Whether only the original is to blame that it hung at first. `judge` compares the rest with `want`.

        When asked again, it must have failed in a worker, and the port must have named that exception in full,
        with status 1. The probe never names a file. Until it hung, the original must have done what the port did.
        """
        return (
            'crash' in want[0] and 'crash' in got[0] and want[0].get('status', 1) == got[0].get('status', 1) == 1
            and parity.failed_in_worker(want[0]['traceback'])
            and parity.names(got[0]['said'], parity.exception(want[0]['traceback']), 'custom' in job or 'argv' not in job)
            and hung[1][:len(got[1])] == got[1] and hung[0].get('trace', '').startswith(got[0].get('trace', ''))
            and hung[0].get('baseline') == got[0].get('baseline')
        )

    def judge(self, job: dict, want: tuple, hung: tuple | None, got: tuple) -> dict:
        requests = sum('request' in e for e in want[1])
        shown = [{k: v for k, v in side[0].items() if k not in ('traceback', 'said')} for side in (want, got)]
        out = {
            'seed': job['seed'], 'mode': job['mode'], 'requests': requests, 'ours': sum('request' in e for e in got[1]),
            'connects': (want[2], got[2]), 'kind': 'same', 'hosts': [(e['tunnel'] or 'plain').split(':')[0] for e in want[1] if 'request' in e],
            'custom': 'custom' in job, 'hung': hung is not None, 'verified': json.dumps(shown[0]).count('true'), 'crash': want[0].get('crash', [''])[0],
        }
        if 'refused' in got[0]:
            return {**out, 'kind': 'refused', 'text': f'{got[0]["refused"]} (reference: {shown[0]})'[:600]}
        rest = ('status', 'stdout', 'stderr', 'baseline', 'trace')
        if job.get('program') == 'detect-secrets' and len(job['files']) > 1 and 'crash' in want[0] and 'crash' in got[0]:
            # After a crash, the original's worker may start on another file before it is stopped.
            for part in ('stderr', 'trace'):
                if want[0].get(part, '').startswith(got[0].get(part, '')):
                    want[0][part] = got[0].get(part, '')
            if want[1][:len(got[1])] == got[1]:
                want = (want[0], got[1], want[2])
        same = want[1] == got[1] and all(want[0].get(k, '') == got[0].get(k, '') for k in rest) and (
            got[0].get('crash') in [*want[0]['crash'], want[0]['text'].startswith('Failed to parse') and 'UnicodeError'] if 'crash' in want[0] else want[0] == got[0])
        if 'hung' in want[0] or 'hung' in got[0] or hung and not self.excused(job, want, hung, got):
            same = False
        if not same:
            text = [f'seed {job["seed"]} {job["mode"]} level {job["level"]} wildness {job["wildness"]} env '
                    + json.dumps({k: v for k, v in job['env'].items() if k not in ('PATH', 'LANG')})]
            if hung:
                text.append(f'  the original hung at first: {json.dumps(hung[0])[:900]}\n  the port said: {got[0].get("said")!r}')
            a, b = (json.dumps(side, indent=0).replace('\\n', '\n').splitlines() for side in shown)
            text += [f'  {line}' for line in difflib.unified_diff(a, b, 'want', 'got', lineterm='', n=1)][:30]
            for i in range(max(len(want[1]), len(got[1]))):
                a, b = (json.dumps(side[1][i])[:900] if i < len(side[1]) else 'nothing' for side in (want, got))
                text.append(f'  {i} same {a[:120]}' if a == b else f'  {i} want {a}\n  {i} got  {b}')
            replies = script(job['seed'], self.server.port, job['wildness'])
            text += [f'  answer {i}: {replies(i)}' for i in range(max(0, len(want[1]) - 5), len(want[1]) + 1)]
            out.update(kind='wrong', text='\n'.join(text))
        return out


def work(program: Path, programs: bool, custom: bool, only: str, inbox, outbox) -> None:
    worker = Worker(program, programs, custom)
    while (seed := inbox.get()) is not None:
        try:
            outbox.put(worker.compare(seed, only))
        except Exception as error:    # A gate that loses a case must not pass.
            outbox.put({'seed': seed, 'kind': 'wrong', 'text': f'seed {seed}: the gate failed: {error!r}'})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--cases', type=int, default=2000)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--jobs', type=int, default=os.cpu_count())
    parser.add_argument('--programs', action='store_true', help='run the real programs')
    parser.add_argument('--custom', action='store_true', help='with --programs: load custom plugins or filters in every run')
    parser.add_argument('--only', default='', choices=['', 'line', 'file', 'hook', 'allowed', 'string'])
    parser.add_argument('--case', type=int, help='run one case, by the seed that a failure prints')
    parser.add_argument('--show', type=int, default=5)
    args = parser.parse_args()
    check_reference()
    if 'set_ok' not in inspect.getsource(http.cookiejar.CookieJar._cookie_from_cookie_tuple):
        # Before CVE-2026-124249 was fixed, a server could delete the cookies of others.
        sys.exit('this Python lacks a security update that changes how it treats cookies: sudo apt-get install python3.12')
    verify_jail.self_test()
    make_certificates(CERTIFICATES)
    if args.programs:
        for name, entry in PROGRAMS[PROFILE].items():
            program = build(entry, f'{PROFILE}/{name}')
    else:
        program = build('detect_secrets.verify_probe.main', 'verify-probe')

    seeds = [args.case] if args.case is not None else [args.seed * 1_000_000 + i for i in range(args.cases)]
    inbox, outbox = multiprocessing.Queue(), multiprocessing.Queue()
    jobs = min(args.jobs, len(seeds))
    workers = [multiprocessing.Process(target=work, args=(program, args.programs, args.custom, args.only, inbox, outbox)) for _ in range(jobs)]
    for each in workers:
        each.start()
    for seed in [*seeds, *[None] * jobs]:
        inbox.put(seed)
    total, reasons, wrong, hosts, crashes = Counter(), Counter(), [], Counter(), Counter()
    for _ in seeds:
        r = outbox.get()
        total[r['kind']] += 1
        if 'mode' not in r:
            wrong.append(r)
            continue
        total[r['mode']] += 1
        total['requests'] += r['requests']
        total['our requests'] += r['ours']
        if r['kind'] == 'refused':
            total['refused requests'] += r['requests']
            total['our refused requests'] += r['ours']
        total['connections'] += r['connects'][0]
        total['our connections'] += r['connects'][1]
        total['reordered'] += r.get('reordered', False)
        total['verified'] += bool(r['verified'])
        total['custom'] += r['custom']
        total['hung'] += r['hung']
        hosts.update(r['hosts'])
        if r['crash']:
            crashes[r['crash']] += 1
        if r['kind'] == 'refused':
            reasons[r['text'].split('(reference')[0].strip()] += 1
        if r['kind'] == 'wrong':
            wrong.append(r)
    for each in workers:
        each.join()
    for r in sorted(wrong, key=lambda r: r['seed'])[:args.show]:
        print(r['text'], '\n')
    print(f'{PROFILE}: {total["same"]} same, {total["wrong"]} wrong, {total["refused"]} refused loudly; {total["reordered"]} in another order of the set')
    print('  modes:', {m: total[m] for m in ('line', 'file', 'hook', 'allowed', 'string')})
    print(f'  requests: reference {total["requests"]}, port {total["our requests"]};',
          f'tunnels: reference {total["connections"]}, port {total["our connections"]}; cases with a verified secret: {total["verified"]}, with custom code: {total["custom"]}')
    print(f'  of these, in cases the port refused: reference {total["refused requests"]}, port {total["our refused requests"]}')
    print('  reference ended with:', dict(crashes), f'and hung at first {total["hung"]} times')
    print('  hosts:', dict(hosts.most_common(16)))
    for reason, n in reasons.most_common():
        print(f'  refused {n}: {reason}')
    if args.cases >= 1000 and args.case is None and (total['requests'] < args.cases / 4 or total['verified'] < args.cases / 20):
        print('  too few requests or verified secrets to mean anything')
        return 1
    if args.programs and args.case is None:
        for trouble in [*check_many_files(), *check_orphans()]:
            print(f'  WRONG: {trouble}')
            wrong.append(trouble)
    # Last, so that `tail` can't hide it.
    print(f'FAILED: {len(wrong)} wrong' if wrong else 'passed')
    return 1 if wrong else 0


def check_many_files() -> list:
    """Many files on several workers, whose requests may come in any order."""
    worker = Worker(BUILD, True)
    folder = Path(tempfile.mkdtemp(prefix='verify-', dir=CACHE))
    rng = random.Random('many files')
    try:
        job = {'folder': str(folder), 'files': [], 'program': 'detect-secrets', 'env': environment(random.Random(3), folder, worker.server.port)}
        ours = f'http://127.0.0.1:{worker.server.port}'
        job['env'] = {**{k: job['env'][k] for k in ('PATH', 'LANG', 'HOME') if k in job['env']}, 'HTTP_PROXY': ours, 'HTTPS_PROXY': ours,
                      'REQUESTS_CA_BUNDLE': str(CERTIFICATES / 'ca.pem')}
        tame = ['AWSKeyDetector', 'IbmCloudIamDetector', 'MailchimpDetector', 'SlackDetector', 'StripeDetector', 'TelegramBotTokenDetector']
        for i in range(300):
            write(job, folder, f'f{i}.txt', surround(rng, rng.choice([MAKERS[p] for p in tame])(rng))[0])
        answers = []
        for ask in (worker.ask_real_reference, worker.ask_program):
            for extra in ([], ['--only-verified']):
                worker.server.reset(lambda i: Reply(b'HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{"ok": true}', keep=True))
                answer = ask({**job, 'argv': ['-c', '8', 'scan', *extra, *job['files']]})
                with worker.server.lock:
                    log = sorted(json.dumps(e, sort_keys=True) for e in tidy(worker.server.log, True))
                answers.append((answer, log))
        print(f'  300 files, 8 workers: {len(answers[0][1])} and {len(answers[1][1])} requests')
        wrong = []
        for i, name in enumerate(('scan', 'scan --only-verified')):
            want, got = answers[i], answers[i + 2]
            if want[1] != got[1] or not want[1]:
                wrong.append(f'many files, {name}: requests differ: {len(want[1])} and {len(got[1])}')
            if want[0].get('stdout') != got[0].get('stdout') or want[0]['status'] or got[0]['status']:
                wrong.append(f'many files, {name}: results differ: {str(want[0])[-300:]} and {str(got[0])[-300:]}')
        return wrong
    finally:
        shutil.rmtree(folder)
        for reference in worker.references.values():
            reference.kill()


def check_orphans() -> list:
    """Kills the program while a server keeps it waiting."""
    wrong = []
    folder = Path(tempfile.mkdtemp(prefix='verify-', dir=CACHE))
    try:
        for i in range(40):
            (folder / f'f{i}.txt').write_text('110201543:' + 'Aa0_' * 8 + 'xyz\n')
        for how in (signal.SIGKILL, signal.SIGTERM, signal.SIGINT):
            with socket.create_server(('127.0.0.1', 0), backlog=64) as silent_server:
                port = silent_server.getsockname()[1]
                proxy = f'http://127.0.0.1:{port}'
                run = subprocess.Popen(
                    [sys.executable, str(ROOT / 'tools/verify_jail.py'), str(port), str(BUILD / PROFILE / 'detect-secrets'), 'scan',
                     *(f'f{i}.txt' for i in range(40))],
                    cwd=folder, env={'PATH': os.environ['PATH'], 'HTTPS_PROXY': proxy, 'HTTP_PROXY': proxy, 'MARK': f'orphan-{port}'},
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                silent_server.settimeout(20)
                held = [silent_server.accept()[0]]
                before = marked(f'orphan-{port}', run.pid)
                # Only the program itself, as `kill` does; a terminal would tell the children too.
                run.send_signal(how)
                run.wait(10)
                for _ in range(100):
                    left = marked(f'orphan-{port}', run.pid)
                    if not left:
                        break
                    time.sleep(0.05)
                if left or not any('curl' in c for c in before):
                    wrong.append(f'{how.name} leaves {left} behind; before it, there was {before}')
                for s in held:
                    s.close()
        print('  killed programs leave no curl behind' if not wrong else '  killed programs leave something behind')
        return wrong
    finally:
        shutil.rmtree(folder)


def marked(mark: str, group: int) -> list:
    """The command names of processes with `MARK=mark` in their environment, or in `group` on a Mac."""
    if MAC:
        return [name for _, name in in_group(group)]
    out = []
    for each in Path('/proc').iterdir():
        try:
            if each.name.isdigit() and f'MARK={mark}\0'.encode() in (each / 'environ').read_bytes():
                out.append((each / 'comm').read_text().strip())
        except OSError:
            pass
    return out


if __name__ == '__main__':
    sys.exit(main())
