"""The fake internet of `tools/verify_gate.py`: one port on 127.0.0.1 that answers for every host.

It is an HTTP proxy, a TLS proxy, a web server and a TLS web server at once. It answers a `CONNECT` itself
with a certificate from a test authority, and never opens a connection to anywhere.
"""
import select
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path

HOSTS = [
    'sts.amazonaws.com', 's3.us.cloud-object-storage.appdomain.cloud', '*.cloudant.com', 'iam.cloud.ibm.com',
    '*.api.mailchimp.com', 'slack.com', 'hooks.slack.com', 'api.softlayer.com', 'api.stripe.com', 'api.telegram.org',
    'example.test', '*.example.test', 'localhost',
]


def make_certificates(folder: Path) -> None:
    """`ca.pem` signs `good`, `expired` and `wrong` (another host); `other-ca.pem` signs `untrusted`."""
    if (folder / 'done').exists():
        return
    folder.mkdir(parents=True, exist_ok=True)

    def openssl(*args: str) -> None:
        subprocess.run(['openssl', *args], cwd=folder, check=True, capture_output=True)

    for ca in ('ca', 'other-ca'):
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3650', '-subj', f'/CN=test {ca}',
                '-keyout', f'{ca}.key', '-out', f'{ca}.pem', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    names = ','.join(f'DNS:{host}' for host in HOSTS) + ',IP:127.0.0.1'
    for name, ca, alt, days in (('good', 'ca', names, '3650'), ('expired', 'ca', names, '-1'),
                                ('wrong', 'ca', 'DNS:wrong.test', '3650'), ('untrusted', 'other-ca', names, '3650')):
        (folder / f'{name}.ext').write_text(f'subjectAltName={alt}\nbasicConstraints=CA:FALSE\n')
        openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=test', '-keyout', f'{name}.key', '-out', f'{name}.csr')
        openssl('x509', '-req', '-in', f'{name}.csr', '-CA', f'{ca}.pem', '-CAkey', f'{ca}.key', '-CAcreateserial',
                '-days', days, '-extfile', f'{name}.ext', '-out', f'{name}.pem')
    (folder / 'done').touch()


class Reply:
    """What to do with one request. `fault` strikes before the request can arrive. The bytes from `pause` on
    come a little later, unless it is 0."""

    def __init__(self, raw=b'', keep=False, fault='', polite=True, pause=0):
        self.raw, self.keep, self.fault, self.polite, self.pause = raw, keep, fault, polite, pause

    def __repr__(self):
        return f'Reply({self.raw[:300]!r}, keep={self.keep}, fault={self.fault!r}, polite={self.polite}, pause={self.pause})'


class Run:
    def __init__(self, script):
        self.script, self.count, self.log, self.connects = script, 0, [], 0


class Server:
    def __init__(self, certificates: Path):
        self.contexts = {}
        for name in ('good', 'expired', 'wrong', 'untrusted'):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificates / f'{name}.pem', certificates / f'{name}.key')
            self.contexts[name] = context
        self.listener = socket.create_server(('127.0.0.1', 0), backlog=64)
        self.port = self.listener.getsockname()[1]
        self.lock = threading.Lock()
        self.reset(lambda i: Reply())
        threading.Thread(target=self.accept, daemon=True).start()

    def reset(self, script) -> None:
        """`script(i)` is what happens to the request that arrives as number i."""
        with self.lock:
            # A thread that outlives its run keeps writing to the old one.
            self.run = Run(script)

    @property
    def log(self) -> list:
        return self.run.log

    @property
    def connects(self) -> int:
        return self.run.connects

    def accept(self) -> None:
        while True:
            connection, _ = self.listener.accept()
            threading.Thread(target=self.serve, args=(connection, self.run), daemon=True).start()

    def take(self, run: Run, entry) -> Reply:
        with self.lock:
            reply = run.script(run.count)
            run.count += 1
            run.log.append(entry)
            return reply

    def upcoming(self, run: Run) -> Reply:
        with self.lock:
            return run.script(run.count)

    def serve(self, s, run: Run) -> None:
        opened = [s]
        try:
            s.settimeout(20)
            self.converse(s, run, opened)
        except (OSError, ValueError):
            pass
        finally:
            for each in reversed(opened):
                try:
                    each.close()
                except OSError:
                    pass

    def converse(self, s, run: Run, opened: list) -> None:
        tunnel, tunnel_login, secure, front = '', '', False, False
        if s.recv(1, socket.MSG_PEEK) == b'\x16':
            s = self.contexts['good'].wrap_socket(s, server_side=True)
            opened.append(s)
            secure = front = True
        first = True
        while True:
            data = b''
            try:
                while b'\r\n\r\n' not in data:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            except (OSError, ValueError):
                data = b''
            if b'\r\n\r\n' not in data:
                if first and tunnel:
                    # The client saw the certificate and left.
                    with self.lock:
                        run.log.append({'left': tunnel})
                return
            first = False
            head, _, body = data.partition(b'\r\n\r\n')
            line, *rest = head.decode('latin-1').split('\r\n')
            headers = [(h.split(':', 1)[0], h.split(':', 1)[1].strip()) for h in rest]
            low = {k.lower(): v for k, v in headers}
            if line.startswith('CONNECT ') and not tunnel:
                tunnel, tunnel_login = line.split(' ')[1], low.get('proxy-authorization', '')
                with self.lock:
                    run.connects += 1
                # The port doesn't try these hosts, so they mustn't use up a step of the script.
                fault = '' if '_' in tunnel else self.upcoming(run).fault
                if fault == 'refuse':
                    s.sendall(self.take(run, {'refused': tunnel, 'login': tunnel_login}).raw)
                    return
                if fault == 'hang up':
                    self.take(run, {'hung up': tunnel, 'login': tunnel_login})
                    return
                s.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                if front:
                    s = self.relay(s, opened)
                first = True
                if s.recv(1, socket.MSG_PEEK) == b'\x16':
                    certificate = fault if fault in self.contexts else 'good'
                    if certificate != 'good':
                        self.take(run, {'bad certificate': tunnel, 'login': tunnel_login})
                    try:
                        s = self.contexts[certificate].wrap_socket(s, server_side=True)
                    except (OSError, ValueError):
                        if certificate == 'good':
                            with self.lock:
                                run.log.append({'left': tunnel})
                        return
                    opened.append(s)
                    secure = True
                    if certificate != 'good':
                        # Nobody should send anything now.
                        if s.recv(1):
                            with self.lock:
                                run.log.append({'TRUSTED A BAD CERTIFICATE': tunnel})
                        return
                continue
            while len(body) < int(low.get('content-length', 0)):
                body += s.recv(65536)
            reply = self.take(run, {
                'request': line, 'tunnel': tunnel, 'login': tunnel_login, 'secure': secure, 'headers': headers,
                'body': body.decode('latin-1'),
            })
            if reply.fault:
                return
            if reply.pause:
                s.sendall(reply.raw[:reply.pause])
                time.sleep(0.03)
            s.sendall(reply.raw[reply.pause:])
            if not reply.keep:
                if secure and reply.polite:
                    s.unwrap()
                return

    def relay(self, outer, opened: list):
        """`ssl` can't wrap a TLS connection in another one."""
        near, far = socket.socketpair()
        opened += [near, far]
        near.settimeout(20)

        def pump() -> None:
            # In one thread, because OpenSSL's connections can't be shared.
            try:
                while True:
                    ready = [outer] if outer.pending() else select.select([outer, far], [], [], 20)[0]
                    if not ready:
                        return
                    for source, target in ((outer, far), (far, outer)):
                        if source in ready:
                            data = source.recv(65536)
                            if not data:
                                far.shutdown(socket.SHUT_RDWR)
                                outer.close()
                                return
                            target.sendall(data)
            except (OSError, ValueError):
                far.close()
                outer.close()

        opened.remove(outer)
        threading.Thread(target=pump, daemon=True).start()
        return near
