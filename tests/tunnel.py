"""Run as the CLI user against a running BusyBox fixture VM."""
import contextlib
import json
import os
import socket
import subprocess as sp
import sys
import tempfile

binary, vm = sys.argv[1:]
socket.setdefaulttimeout(5)


def run(*args, data=b''):
    return sp.check_output([binary, *args], input=data, timeout=10)


@contextlib.contextmanager
def listener(*args):
    with sp.Popen([binary, 'tunnel', vm, *args, '--listen', '0'],
                  stderr=sp.PIPE, text=True) as proc:
        try:
            line = proc.stderr.readline()
            assert line.startswith('Listening on 127.0.0.1:'), line
            yield ('127.0.0.1', int(line.rsplit(':', 1)[1]))
        finally:
            proc.terminate()


# ProxyCommand must deliver a banner even if it arrives in the same read
# as the broker handshake and neither side sends anything else yet.
with tempfile.TemporaryDirectory() as root, socket.socket(socket.AF_UNIX) as broker:
    broker.bind(root + '/local')
    broker.listen()
    env = dict(os.environ, PASIV_RUN=root, XDG_STATE_HOME=root)
    env.pop('PASIV_TOKEN', None)
    with sp.Popen([binary, 'tunnel', vm, '22', '--stdio'], env=env,
                  stdin=sp.PIPE, stdout=sp.PIPE) as proc:
        with broker.accept()[0] as stream:
            assert json.loads(stream.makefile('rb').readline())['op']['Tunnel']['port'] == 22
            banner = b'SSH-2.0-test\r\n' + bytes(range(256))
            stream.sendall(b'{"tunnel":true}\n' + banner)
            assert proc.stdout.read(len(banner)) == banner
            proc.stdin.write(banner)
            proc.stdin.close()
            assert stream.makefile('rb').read() == banner
        assert proc.wait(timeout=2) == 0

run('exec', vm, 'sh', '-ec', '''
echo tunnel-ok >/run/index.html
busybox httpd -p 8080 -h /run
echo "test.local 192.0.2.1" >/run/dns.conf
busybox dnsd -d -p 5353 -c /run/dns.conf
''')
vm_id = json.loads(run('inspect', vm))['id']
request = b'GET / HTTP/1.0\r\n\r\n'
# An individual offline transition keeps on-link connectivity only.
run('network', vm, 'offline')
info = json.loads(run('inspect', vm))
assert not info['effective_online']
for family in ('-4', '-6'):
    assert b'default' not in run('exec', vm, 'busybox', 'ip', family, 'route')
# The broker must still reject guest-initiated packets to a host socket.
with socket.socket(type=socket.SOCK_DGRAM) as host:
    host.bind((info['addresses'][1], 0))
    run('exec', vm, 'busybox', 'nc', '-u', '-w', '1', *map(str, host.getsockname()), data=b'test')
    host.setblocking(False)
    try:
        host.recv(16)
    except BlockingIOError:
        pass
    else:
        raise AssertionError('guest reached a host UDP service')
assert run('tunnel', vm_id, '8080', '--stdio', data=request).endswith(b'tunnel-ok\n')
with listener('8080') as addr:
    with socket.create_connection(addr) as a, socket.create_connection(addr) as b:
        for client in (a, b):
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
        for client in (b, a):
            assert client.makefile('rb').read().endswith(b'tunnel-ok\n')

# A DNS A query with different transaction IDs for each local sender.
query = bytes.fromhex('0100 0001 0000 0000 0000 04') + b'test\x05local\0\0\1\0\1'
packet = b'ab' + query
with sp.Popen([binary, 'tunnel', vm, '5353', '--udp', '--stdio'],
              stdin=sp.PIPE, stdout=sp.PIPE) as proc:
    proc.stdin.write(len(packet).to_bytes(2, 'big') + packet)
    proc.stdin.flush()
    size = int.from_bytes(proc.stdout.read(2), 'big')
    response = proc.stdout.read(size)
    assert response[:2] == b'ab' and response.endswith(socket.inet_aton('192.0.2.1'))
    proc.stdin.close()
    assert proc.wait(timeout=2) == 0
with listener('5353', '--udp') as addr:
    with socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket(type=socket.SOCK_DGRAM) as b:
        for client, tag in [(a, b'aa'), (b, b'bb'), (a, b'cc')]:
            client.sendto(tag + query, addr)
        assert b.recv(512)[:2] == b'bb'
        assert {a.recv(512)[:2], a.recv(512)[:2]} == {b'aa', b'cc'}

run('network', vm, 'online')
for family in ('-4', '-6'):
    assert b'default via' in run('exec', vm, 'busybox', 'ip', family, 'route')
assert run('tunnel', vm, '8080', '--stdio', data=request).endswith(b'tunnel-ok\n')
