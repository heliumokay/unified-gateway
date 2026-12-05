"""Optional loopback-only observer export, independent of the public listener.

One daemon thread and one connection at a time; no request/control callbacks.
Binding, authentication and all I/O happen on the daemon. Startup and close
never wait for it. An unavailable listener only makes collection unavailable.
"""
import os
import socket
import threading
import time
from .lifecycle_observation_http import response


class Headers:
    def __init__(self, items): self._items = items
    def items(self): return self._items


class Export:
    def __init__(self, observer, environ):
        self.observer = observer
        self.environ = environ
        self.stopped = threading.Event()
        self.ready = threading.Event()
        self.address = None
        self.status = 'starting'
        self.thread = threading.Thread(target=self.run, name='lifecycle-export', daemon=True)

    def close(self):
        self.stopped.set()

    def run(self):
        try:
            port = int(self.environ['GATEWAY_LIFECYCLE_EXPORT_PORT'])
            if not 1 <= port <= 65535: raise ValueError('port')
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                # Restart can reuse completed TCP connections in TIME_WAIT.
                # An active listener still owns this address exclusively.
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                # No SO_REUSEPORT: two producers cannot silently share a port.
                listener.bind(('127.0.0.1', port))
                listener.listen(2)
                listener.settimeout(0.25)
                self.address = listener.getsockname()
                self.status = 'listening'
                self.ready.set()
                while not self.stopped.is_set():
                    try:
                        connection, peer = listener.accept()
                    except socket.timeout:
                        continue
                    with connection:
                        connection.settimeout(0.25)
                        try: self.serve(connection, peer[0])
                        except Exception: pass
        except Exception:
            self.status = 'unavailable'
        finally:
            self.ready.set()
            if self.status == 'listening': self.status = 'stopped'

    def serve(self, connection, peer):
        raw = bytearray()
        deadline = time.monotonic() + 0.25
        while b'\r\n\r\n' not in raw:
            remaining = deadline - time.monotonic()
            if remaining <= 0: return
            connection.settimeout(remaining)
            part = connection.recv(8193 - len(raw))
            if not part: return
            raw.extend(part)
            if len(raw) > 8192: return
        head, tail = bytes(raw).split(b'\r\n\r\n', 1)
        if tail: return
        lines = head.decode('ascii').split('\r\n')
        method, target, version = lines[0].split(' ')
        if version not in ('HTTP/1.0', 'HTTP/1.1') or len(lines) > 33: return
        pairs = []
        for line in lines[1:]:
            name, separator, value = line.partition(':')
            if not separator or not name or any(c.isspace() for c in name): return
            pairs.append((name, value.strip()))
        if any(k.lower() in ('content-length', 'transfer-encoding') for k, _ in pairs): return
        status, body = response(method, target, peer, Headers(pairs), self.observer,
                                environ=self.environ)
        header = ('HTTP/1.1 %d Result\r\nContent-Type: application/json\r\n'
                  'Content-Length: %d\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n'
                  % (status, len(body))).encode('ascii')
        connection.sendall(header + body)


def start(observer, environ=None):
    """Fail-open for control; no sockets/files opened on the caller thread."""
    try:
        env = os.environ if environ is None else environ
        captured = {k: env[k] for k in ('GATEWAY_LIFECYCLE_EXPORT_PORT',
                                        'GATEWAY_LEDGER_EXPORT_TOKEN_FILE',
                                        'GATEWAY_COMPONENT_EXPORT_TOKEN_FILE') if k in env}
        if 'GATEWAY_LIFECYCLE_EXPORT_PORT' not in captured: return None
        export = Export(observer, captured)
        export.thread.start()
        return export
    except Exception:
        return None
