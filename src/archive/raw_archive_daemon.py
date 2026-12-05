#!/usr/bin/python3 -I
"""Linux credential-authenticated socket consumer; sole raw archive writer."""
import argparse
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import struct
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
from raw_archive_client import HEADER, MAGIC, CHUNK
from raw_archive_store import Store

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--root',required=True)
    p.add_argument('--socket',required=True)
    p.add_argument('--key-file',required=True)
    args=p.parse_args()
    key=Path(args.key_file).read_bytes()
    if len(key)!=32: raise ValueError('archive_key_length')
    roles={pwd.getpwnam('unified-gateway-inbound').pw_uid:'inbound',
           pwd.getpwnam('unified-gateway-primary').pw_uid:'primary'}
    store=Store(args.root,key)
    sock=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4*1024*1024)
    path=Path(args.socket)
    if path.exists(): path.unlink()
    sock.bind(str(path)); os.chmod(path,0o660)
    sock.settimeout(1)
    running=True
    def stop(*_):
        nonlocal running
        running=False
    signal.signal(signal.SIGTERM,stop); signal.signal(signal.SIGINT,stop)
    rejected=0; last=0
    try:
        while running:
            try:
                data,anc,flags,_=sock.recvmsg(HEADER.size+CHUNK, socket.CMSG_SPACE(12))
                creds=[struct.unpack('3i',x[2][:12]) for x in anc
                       if x[0]==socket.SOL_SOCKET and x[1]==socket.SCM_CREDENTIALS and len(x[2])>=12]
                if len(creds)!=1 or creds[0][1] not in roles or flags & (socket.MSG_TRUNC|socket.MSG_CTRUNC):
                    rejected+=1; continue
                magic,kind,aid,seq=HEADER.unpack(data[:HEADER.size])
                if magic!=MAGIC: rejected+=1; continue
                store.ingest(roles[creds[0][1]],kind,aid.hex(),seq,data[HEADER.size:])
            except socket.timeout:
                pass
            except (ValueError,struct.error):
                rejected+=1
            if time.monotonic()-last>10:
                last=time.monotonic(); store.sweep()
                print(json.dumps({'event':'raw_archive_status','at_ms':int(time.time()*1000),
                                  'active':len(store.active),'unauthorized_or_invalid':rejected,
                                  **store.stats}),flush=True)
    finally:
        store.close(); sock.close()

if __name__=='__main__': main()
