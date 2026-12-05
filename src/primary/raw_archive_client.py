"""Best-effort archive producer. No filesystem, encryption, or waits on request paths."""
import errno
import json
import os
import queue
import socket
import struct
import threading
import time
import uuid

HEADER = struct.Struct('!4sB16sQ')
MAGIC = b'GRA1'
CHUNK = 32768
FIELDS = ('edge_transaction_id', 'request_id', 'request_id_origin', 'transaction_id',
          'run_step_id', 'capture_group_id', 'path', 'content_type', 'status', 'capture_outcome')

class Producer:
    def __init__(self, path, *, max_bytes=None, max_items=None):
        if max_bytes is None:
            max_bytes = int(os.environ.get("GATEWAY_RAW_ARCHIVE_MAX_BYTES", str(128*1024*1024)))
        if max_items is None:
            max_items = int(os.environ.get("GATEWAY_RAW_ARCHIVE_MAX_ITEMS", "4096"))
        self.path = path
        self.max_bytes, self.max_items = max_bytes, max_items
        self.q = queue.Queue()
        self.lock = threading.Lock()
        self.bytes = self.items = self.dropped = self.send_errors = 0
        self.instance = uuid.uuid4().hex
        self.thread = threading.Thread(target=self._run, daemon=True, name='raw-archive-producer')
        self.thread.start()

    def put(self, kind, aid, seq, body):
        if not self.lock.acquire(False):
            self.dropped += 1
            return False
        try:
            if self.items >= self.max_items or self.bytes + len(body) > self.max_bytes:
                self.dropped += 1
                return False
            self.bytes += len(body)
            self.items += 1
            self.q.put_nowait((kind, aid, seq, body))
            return True
        finally:
            self.lock.release()

    def _run(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 256*1024)
        # Only this bounded background worker may wait for the local receiver.
        # Immediate nonblocking bursts overflow Linux's short datagram queue on
        # ordinary multi-megabyte payloads, even with a healthy receiver.
        sock.setblocking(False)
        def send(packet):
            deadline=time.monotonic()+.25
            while True:
                try:
                    return sock.sendto(packet,self.path)
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN,errno.EWOULDBLOCK,errno.ENOBUFS) or time.monotonic()>=deadline:
                        raise
                    time.sleep(.001)
        last = 0
        while True:
            item = None
            try:
                item = self.q.get(timeout=1)
                kind, aid, seq, body = item
                if kind == 2:
                    for off in range(0, len(body), CHUNK):
                        send(HEADER.pack(MAGIC, kind, aid, seq + off//CHUNK) + body[off:off+CHUNK])
                else:
                    send(HEADER.pack(MAGIC, kind, aid, seq) + body)
            except queue.Empty:
                pass
            except Exception:
                self.send_errors += 1
            finally:
                if item is not None:
                    with self.lock:
                        self.bytes -= len(item[3])
                        self.items -= 1
                    self.q.task_done()
            if time.monotonic() - last >= 5:
                last = time.monotonic()
                stats = {'instance': self.instance, 'pid': os.getpid(),
                         'dropped': self.dropped, 'send_errors': self.send_errors,
                         'queue_bytes': self.bytes, 'queue_items': self.items}
                try:
                    send(HEADER.pack(MAGIC, 4, bytes(16), 0) + json.dumps(stats).encode())
                except Exception:
                    self.send_errors += 1

class Capture:
    def __init__(self, producer, stage, metadata):
        self.producer, self.aid = producer, uuid.uuid4().bytes
        self.seq = self.size = 0
        self.loss = False
        self.closed = False
        safe = {k: v for k, v in metadata.items() if k in FIELDS and
                (type(v) is int or (isinstance(v, str) and len(v) <= 256))}
        body = json.dumps({'stage': stage, 'metadata': safe,
                           'producer_instance': producer.instance}, separators=(',', ':')).encode()
        self.loss = not producer.put(1, self.aid, 0, body)

    def data(self, body):
        if self.closed or not body:
            return
        # ASGI/read_request_body supply immutable bytes; retaining a reference
        # avoids another large request-body copy on the event-loop thread.
        if type(body) is not bytes:
            self.loss = True
            return
        count = (len(body) + CHUNK - 1)//CHUNK
        seq=self.seq
        self.seq += count
        self.size += len(body)
        try:
            if not self.producer.put(2, self.aid, seq, body):
                self.loss = True
        except Exception:
            self.loss = True

    def close(self, *, observed_complete, termination='returned', status=None):
        if self.closed:
            return
        self.closed = True
        body = json.dumps({'chunks': self.seq, 'bytes': self.size, 'loss': self.loss,
                           'observed_complete': bool(observed_complete),
                           'termination': termination, 'status': status}, separators=(',', ':')).encode()
        self.producer.put(3, self.aid, self.seq, body)

class NullCapture:
    def data(self, body):
        pass
    def close(self, **kw):
        pass

_producer = None
_init_lock = threading.Lock()

def begin(stage, metadata):
    global _producer
    try:
        path = os.environ.get('GATEWAY_RAW_ARCHIVE_SOCKET', '')
        if not path:
            return NullCapture()
        if _producer is None:
            if not _init_lock.acquire(False):
                return NullCapture()
            try:
                if _producer is None:
                    _producer = Producer(path)
            finally:
                _init_lock.release()
        return Capture(_producer, stage, metadata)
    except Exception:
        return NullCapture()

def snapshot(stage, body, **metadata):
    try:
        capture = begin(stage, metadata)
        capture.data(body)
        capture.close(observed_complete=True)
    except Exception:
        pass

def _observed_content_type(headers):
    """Only a single actually observed, supported media type; never sniff bytes."""
    try:
        values=[v for k,v in headers if k.lower()==b'content-type']
        if len(values)!=1:return None
        value=values[0].split(b';',1)[0].strip().lower()
        return value.decode('ascii') if value in (b'application/json',b'text/event-stream') else None
    except Exception:
        return None


class Boundary:
    """Observe only receives requested by the app and sends returned by ASGI.

    Never reads ahead, replays receive, changes messages, or handles disconnect
    differently. A complete response means ASGI send returned, not client receipt.
    """
    def __init__(self, app, stage):
        self.app, self.stage = app, stage

    async def __call__(self, scope, receive, send):
        if scope.get('type') != 'http' or scope.get('path') not in ('/v1/chat/completions', '/v1/responses'):
            return await self.app(scope, receive, send)
        state = scope.get('state', {})
        metadata = {k: state[k] for k in FIELDS if k in state}
        metadata.update(path=scope.get('path'), capture_group_id=uuid.uuid4().hex)
        try:
            incoming_meta = dict(metadata)
            media_type = _observed_content_type(scope.get('headers', []))
            if media_type: incoming_meta['content_type'] = media_type
            incoming = begin(self.stage + '_request', incoming_meta)
        except Exception:
            return await self.app(scope, receive, send)
        outgoing = None
        in_done = out_done = False
        status = None
        termination = 'app_returned'

        async def observed_receive():
            nonlocal in_done
            message = await receive()
            try:
                if message.get('type') == 'http.request':
                    incoming.data(message.get('body', b''))
                    if not message.get('more_body', False):
                        in_done = True
                        incoming.close(observed_complete=True)
            except Exception:
                pass
            return message

        async def observed_send(message):
            nonlocal out_done, status, outgoing
            # The response header is known here, before sending is attempted.
            # Capture metadata describes that attempted response; footer status
            # and body submission still require the original send to return.
            try:
                if outgoing is None and message.get('type') == 'http.response.start':
                    outgoing_meta = dict(metadata)
                    media_type = _observed_content_type(message.get('headers', []))
                    if media_type: outgoing_meta['content_type'] = media_type
                    outgoing = begin(self.stage + '_response', outgoing_meta)
            except Exception:
                outgoing = NullCapture()
            # A failed send is not included as a successfully submitted fragment.
            # Authorized output is separately captured in Primary before delivery.
            await send(message)
            try:
                if message.get('type') == 'http.response.start':
                    status = message.get('status')
                elif message.get('type') == 'http.response.body':
                    if outgoing is None: outgoing = begin(self.stage + '_response', metadata)
                    outgoing.data(message.get('body', b''))
                    if not message.get('more_body', False):
                        out_done = True
            except Exception:
                pass

        try:
            return await self.app(scope, observed_receive, observed_send)
        except BaseException:
            termination = 'app_or_transport_exception'
            raise
        finally:
            try:
                incoming.close(observed_complete=in_done, termination=termination)
            except Exception:
                pass
            try:
                if outgoing is None: outgoing = begin(self.stage + '_response', metadata)
                outgoing.close(observed_complete=out_done, termination=termination, status=status)
            except Exception:
                pass
