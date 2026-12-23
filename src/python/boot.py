# Starts the program that arrives on the first descriptor given. Must run on any Python, to say so if it is
# too old. `-c` puts the working directory on `sys.path`; the original's scripts don't.
import sys
if sys.path and sys.path[0] == '':
    del sys.path[0]
import os, struct
reading, writing = int(sys.argv[1]), int(sys.argv[2])
def read(size):
    data = b''
    while len(data) < size:
        part = os.read(reading, size - len(data))
        if not part:
            os._exit(1)
        data += part
    return data
code = read(struct.unpack('<I', read(4))[0])
if sys.version_info < (3, 8):
    reply = ('{"old": "%d.%d"}' % sys.version_info[:2]).encode()
    os.write(writing, struct.pack('<II', len(reply), 0) + reply)
    sys.exit(1)
scope = {'__name__': '<detect-secrets helper>'}
exec(compile(code, '<detect-secrets helper>', 'exec'), scope)
scope['serve'](reading, writing)
