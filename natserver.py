#!/usr/bin/env python3
"""Open replacement for the offline P2P / NAT traversal server used by TVT-based viewer apps (see NOTES.md).

Layers, all little-endian:
  1. HTTP  GET /NatServer/CNatServerList.xml (apps) or NatServerList.xml (recorders)
           -> list of NAT servers (Addr/Port/TestPort)
  2. UDP   TVT reliable-UDP ("CNatUdt"): 24-byte header + payload
  3. Block 8-byte header (u16 version=0x0100, u16 options, i32 len) + XML command
"""
import os, random, re, select, socket, struct, threading, time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

PUBLIC_IP = os.environ.get("NAT_PUBLIC_IP", "127.0.0.1")   # address handed to clients
NAT_PORT = int(os.environ.get("NAT_PORT", "8989"))
HTTP_PORT = int(os.environ.get("NAT_HTTP_PORT", "80"))
ACME_DIR = os.environ.get("ACME_DIR", "")      # certbot --webroot path, to get a TLS cert for dnsserver's DoT
ACME_RE = re.compile(rb"^GET /\.well-known/acme-challenge/([A-Za-z0-9_-]{16,128}) HTTP/")

SYN, DATA, ACK, RST = 0, 1, 2, 3
HDR = struct.Struct("<BBBBIIIII")        # category cmd optionEnable reserved connId sendIdx recvIdx seq ack
SYN_TAG = b"\xfe\xfe\x00\x01"            # protocolTag 0xfefe, version 0x0100
BLK = struct.Struct("<HHi")

# NatTraversalCmdId: requests 1000x, replies 2000x (reply = request + 10000)
HEARTBEAT, DEVICE_UNREGISTER = 1, 2
DEVICE_REGISTER_REQ, CLIENT_CONNECT_P2P_REQ, NOTIFY_CONNECT_P2P_REQ = 10001, 10002, 10003
CLIENT_CONNECT_RELAY_REQ, NOTIFY_CONNECT_RELAY_REQ, FETCH_DEVICE_REQ, DEVICE_MODIFY_REQ = 10004, 10005, 10006, 10007
# TraversalReplyStatus
STATUS_OK, STATUS_UNKNOWN, STATUS_DEVICE_OFFLINE, STATUS_DEVICE_REGISTERED = 0, 1, 2, 3
STATUS_SERVER_OVERLOAD, STATUS_DEVICE_NO_RELAY, STATUS_PEER_INVALID = 4, 5, 6

DEVICES = {}   # SN -> Conn of a registered recorder (filled by DEVICE_REGISTER_REQ)

# --- connect / relay brokering (the media layer) ---
# Relay media is a SEPARATE plain-TCP stream (not the UDP signalling path): 8-byte header
# (u16 version=0x0100, u8 option, u8 cmdID, u32 cmdDataSize LE) + payload. cmdID 0=REGISTER
# (9-byte body: u32 connId LE, u32 deviceNo, u8 role), 1=RESULT (u32 status), 3=DATA (raw media).
RELAY_PORT = int(os.environ.get("NAT_RELAY_PORT", "8988"))
ALLOW_SNS = {s.strip().upper() for s in os.environ.get("NAT_ALLOW_SNS", "").split(",") if s.strip()}
RELAY_IDLE = 30        # s an unpaired relay leg waits for its peer before giving up
RELAY_TTL = 60         # s an issued RelayConnectionId stays valid before both legs connect
MAX_RELAY = 256        # cap on outstanding relay sessions (public server: bound open-relay abuse)
RLY = struct.Struct("<HBBI")       # relay TCP framing
RLY_REGISTER, RLY_RESULT, RLY_DATA = 0, 1, 3
PENDING_RELAY = {}     # RelayConnectionId -> monotonic issue time (issued, no leg yet)
RELAY_WAIT = {}        # RelayConnectionId -> (sock, Event): first leg parked for its peer
RELAY_LOCK = threading.Lock()
SRV_SEQ = 0            # RequestSeq counter for server-initiated pushes (NOTIFY_*)


def log(*a):
    print(*a, flush=True)


def allowed(no):
    """Gate brokering to an allowlist when NAT_ALLOW_SNS is set (empty = open, vendor-compatible)."""
    return not ALLOW_SNS or no in ALLOW_SNS


def relay_issue():
    """Reserve a fresh RelayConnectionId, or None if too many are outstanding."""
    now = time.monotonic()
    with RELAY_LOCK:
        for k in [k for k, t in PENDING_RELAY.items() if now - t > RELAY_TTL]:
            del PENDING_RELAY[k]
        if len(PENDING_RELAY) + len(RELAY_WAIT) >= MAX_RELAY:
            return None
        connid = random.randrange(1, 0x7FFFFFFF)
        while connid in PENDING_RELAY or connid in RELAY_WAIT:
            connid = random.randrange(1, 0x7FFFFFFF)
        PENDING_RELAY[connid] = now
    return connid


class Conn:
    """One client's reliable-UDP session (server side)."""

    def __init__(self, sock, addr, category, cid, peer_seq):
        self.sock, self.addr, self.cat, self.cid = sock, addr, category, cid
        self.seq = random.randrange(1, 0x7FFFFFFF)   # our initial sequence
        self.peer_seq = peer_seq                      # last in-order seq received
        self.send_idx = 0
        self.peer_idx = 0
        self.buf = b""                                # reassembled byte stream
        self.device_no = None                         # set once this session registers a recorder
        self.info = {}                                # RefuseRelay/NatType/UpnpPort/ExtraInfo/P2PVersion

    def raw(self, cmd, seq, ack, payload=b""):
        self.send_idx += 1
        self.sock.sendto(HDR.pack(self.cat, cmd, 1, 0, self.cid, self.send_idx, self.peer_idx, seq, ack) + payload, self.addr)

    def on_packet(self, cmd, send_idx, seq, payload):
        self.peer_idx = max(self.peer_idx, send_idx)
        if cmd == SYN:                                 # (re)transmitted SYN: answer SYN+ACK
            self.raw(SYN, self.seq, self.peer_seq, SYN_TAG)
        elif cmd == DATA:
            if seq == self.peer_seq + 1:               # ponytail: in-order only, client resends gaps
                self.peer_seq = seq
                self.buf += payload
                self.drain()
            self.raw(ACK, 0, self.peer_seq)
        elif cmd == RST:
            log("RST from", self.addr)
            self.unregister()

    def unregister(self):
        if self.device_no and DEVICES.get(self.device_no) is self:
            del DEVICES[self.device_no]
            log("device gone", self.device_no, self.addr)

    def drain(self):
        while len(self.buf) >= BLK.size:
            ver, opts, n = BLK.unpack_from(self.buf)
            if not 1 <= n <= 1023:                     # recorder's parser rejects anything outside 1..1023
                log("bad block len", n, "from", self.addr)
                self.buf = b""
                return
            if len(self.buf) < BLK.size + n:
                return
            body, self.buf = self.buf[BLK.size:BLK.size + n], self.buf[BLK.size + n:]
            log("XML <-", self.addr, body.decode("utf-8", "replace"))
            self.on_xml(body)

    def send_xml(self, xml: bytes):
        assert len(xml) <= 1023, "XML block over the recorder's 1023-byte parse limit"
        self.seq += 1
        self.raw(DATA, self.seq, self.peer_seq, BLK.pack(0x0100, 0, len(xml)) + xml)
        log("XML ->", self.addr, xml.decode())

    def on_xml(self, body):
        try:
            cmd = ET.fromstring(body.rstrip(b"\0")).find("Cmd")
            cid = int(cmd.get("id"))
        except (ET.ParseError, AttributeError, TypeError, ValueError):
            log("bad XML from", self.addr)
            return
        f = {e.tag: (e.text or "") for e in cmd}
        reqseq = f.get("RequestSeq", "0")
        if cid == DEVICE_REGISTER_REQ:
            # recorder announces itself; its public address is the UDP source we see.
            no = f.get("DeviceNo", "").upper()
            if not no:
                return
            self.device_no = no
            self.info = {k: f[k] for k in ("RefuseRelay", "NatType", "UpnpPort", "ExtraInfo", "P2PVersion") if f.get(k)}
            DEVICES[no] = self
            ip, port = self.addr
            log("device register", no, self.addr)
            # PeerIp/PeerPort are the recorder's public addr (Provision-family needs them;
            # TW-E304 lacks those tags and ignores unknown children). SessionId: opaque, nonzero.
            self.reply(DEVICE_REGISTER_REQ + 10000, reqseq, STATUS_OK,
                       PeerIp=ip, PeerPort=port, SessionId=f.get("SessionId") or self.cid)
        elif cid == DEVICE_MODIFY_REQ:
            for k in ("RefuseRelay", "NatType", "UpnpPort", "ExtraInfo"):
                if k in f:
                    self.info[k] = f[k]
            self.reply(DEVICE_MODIFY_REQ + 10000, reqseq, STATUS_OK)
        elif cid == FETCH_DEVICE_REQ:
            dev = DEVICES.get(f.get("DeviceNo", "").upper())
            if dev is None:
                self.reply(FETCH_DEVICE_REQ + 10000, reqseq, STATUS_DEVICE_OFFLINE)
            else:
                ip, port = dev.addr
                extra = {k: dev.info[k] for k in ("NatType", "UpnpPort", "ExtraInfo") if k in dev.info}
                self.reply(FETCH_DEVICE_REQ + 10000, reqseq, STATUS_OK, DevicePeerIp=ip,
                           DevicePeerPort=port, CanRelay=0 if dev.info.get("RefuseRelay", "0") not in ("", "0") else 1,
                           **extra)
        elif cid == CLIENT_CONNECT_P2P_REQ:
            # app wants a direct P2P link to a recorder: notify the recorder of the app's
            # public address, tell the app the recorder's, and let them hole-punch (no media here).
            no = f.get("DeviceNo", "").upper()
            dev = DEVICES.get(no)
            if dev is None or not allowed(no):
                self.reply(CLIENT_CONNECT_P2P_REQ + 10000, reqseq, STATUS_DEVICE_OFFLINE)
                return
            aip, aport = self.addr
            dip, dport = dev.addr
            dev.push(NOTIFY_CONNECT_P2P_REQ, RequestPeerIp=aip, RequestPeerPort=aport,
                     NatType=f.get("NatType", "0"), P2PVersion=f.get("P2PVersion", "0.1"),
                     ConnectionId=f.get("ConnectionId", "0"))
            extra = {k: dev.info[k] for k in ("UpnpPort",) if dev.info.get(k)}
            if dev.info.get("RefuseRelay"):
                extra["RefuseRelay"] = dev.info["RefuseRelay"]
            self.reply(CLIENT_CONNECT_P2P_REQ + 10000, reqseq, STATUS_OK, DevicePeerIp=dip,
                       DevicePeerPort=dport, NatType=dev.info.get("NatType", "0"), **extra)
        elif cid == CLIENT_CONNECT_RELAY_REQ:
            # P2P failed (symmetric NAT etc.): broker a relay. Both sides TCP-connect to our
            # relay port with the same RelayConnectionId; we pair them and splice bytes.
            no = f.get("DeviceNo", "").upper()
            dev = DEVICES.get(no)
            if dev is None or not allowed(no):
                self.reply(CLIENT_CONNECT_RELAY_REQ + 10000, reqseq, STATUS_DEVICE_OFFLINE)
                return
            connid = relay_issue()
            if connid is None:
                self.reply(CLIENT_CONNECT_RELAY_REQ + 10000, reqseq, STATUS_SERVER_OVERLOAD)
                return
            self.reply(CLIENT_CONNECT_RELAY_REQ + 10000, reqseq, STATUS_OK, RelayServerIp=PUBLIC_IP,
                       RelayServerPort=RELAY_PORT, RelayConnectionId=connid)
            dev.push(NOTIFY_CONNECT_RELAY_REQ, RelayServerIp=PUBLIC_IP, RelayServerPort=RELAY_PORT,
                     RelayConnectionId=connid)
        elif cid not in (HEARTBEAT, NOTIFY_CONNECT_P2P_REQ + 10000, NOTIFY_CONNECT_RELAY_REQ + 10000):
            log("unhandled cmd", cid, f)   # NOTIFY_* replies from the recorder are bare acks

    def reply(self, cid, reqseq, status, **fields):
        x = '<Nat version="0.4.0.1"><Cmd id="%d"><RequestSeq>%s</RequestSeq><Status>%d</Status>' % (cid, escape(reqseq), status)
        x += "".join("<%s>%s</%s>" % (k, escape(str(v)), k) for k, v in fields.items())
        self.send_xml((x + "</Cmd></Nat>").encode())

    def push(self, cid, **fields):
        """Server-initiated request to a registered recorder (NOTIFY_CONNECT_*); no Status field."""
        global SRV_SEQ
        with RELAY_LOCK:
            SRV_SEQ += 1
            seq = SRV_SEQ
        x = '<Nat version="0.4.0.1"><Cmd id="%d"><RequestSeq>%d</RequestSeq>' % (cid, seq)
        x += "".join("<%s>%s</%s>" % (k, escape(str(v)), k) for k, v in fields.items())
        self.send_xml((x + "</Cmd></Nat>").encode())


def udp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", NAT_PORT))
    conns = {}
    while True:
        d, addr = s.recvfrom(2048)
        if len(d) < HDR.size:
            continue
        cat, cmd, _opt, _res, cid, send_idx, _ridx, seq, ack = HDR.unpack_from(d)
        key = (addr, cid)
        c = conns.get(key)
        if cmd == SYN and c is None:
            if d[HDR.size:HDR.size + 2] != b"\xfe\xfe":
                continue
            c = conns[key] = Conn(s, addr, cat, cid, seq)
            log("SYN from", addr, "cid=%08x" % cid)
        if c:
            c.on_packet(cmd, send_idx, seq, d[HDR.size:])


# Apps ask for CNatServerList.xml; a related TVT recorder's boot log asks for NatServerList.xml (see NOTES.md).
LIST_PATHS = (b"/NatServer/CNatServerList.xml", b"/NatServer/NatServerList.xml")
SERVER_LIST = ('<?xml version="1.0" encoding="UTF-8"?>\n<ServerList><Item><Addr>%s</Addr>'
               '<Port>%d</Port><TestPort>%d</TestPort></Item></ServerList>')


def http_server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", HTTP_PORT))
    s.listen(16)
    while True:
        c, a = s.accept()
        c.settimeout(5)
        req = b""
        try:
            while b"\r\n\r\n" not in req and len(req) < 8192:
                d = c.recv(4096)
                if not d:
                    break
                req += d
        except OSError:
            pass
        line = req.split(b"\r\n", 1)[0]
        log("HTTP", a, line.decode("latin-1"))
        if any(p in line for p in LIST_PATHS):
            body = (SERVER_LIST % (PUBLIC_IP, NAT_PORT, NAT_PORT + 1)).encode()
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        elif ACME_DIR and ACME_RE.match(line):
            # Let's Encrypt HTTP-01 (certbot --webroot); token is base64url, so no path traversal
            try:
                body = open(os.path.join(ACME_DIR, ".well-known/acme-challenge", ACME_RE.match(line).group(1).decode()), "rb").read()
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
            except OSError:
                c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        else:
            c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        c.close()


def _recvn(sock, n):
    buf = b""
    while len(buf) < n:
        d = sock.recv(n - len(buf))
        if not d:
            return None
        buf += d
    return buf


def _splice(a, b):
    """Forward bytes both ways between two paired relay legs until either closes."""
    try:
        while True:
            r, _, _ = select.select((a, b), (), (), RELAY_IDLE * 20)
            if not r:
                return
            for s in r:
                d = s.recv(65536)
                if not d:
                    return
                (b if s is a else a).sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def relay_leg(c, addr):
    """One relay TCP connection: read its REGISTER, pair it by RelayConnectionId, then splice."""
    try:
        hdr = _recvn(c, RLY.size)
        if not hdr:
            c.close()
            return
        _ver, _opt, cmd, ln = RLY.unpack(hdr)
        if cmd != RLY_REGISTER or not 4 <= ln <= 64:
            c.close()
            return
        body = _recvn(c, ln)
        if not body:
            c.close()
            return
        connid = struct.unpack_from("<I", body)[0]
        with RELAY_LOCK:
            if connid not in PENDING_RELAY and connid not in RELAY_WAIT:
                c.close()                      # not a RelayConnectionId we issued
                return
            entry = RELAY_WAIT.get(connid)
            if entry is None:
                ev = threading.Event()
                RELAY_WAIT[connid] = (c, ev)
                first = True
            else:
                del RELAY_WAIT[connid]
                PENDING_RELAY.pop(connid, None)
                peer, ev = entry
                first = False
        if first:
            if ev.wait(RELAY_IDLE):
                return                         # paired; the second leg owns both sockets now
            with RELAY_LOCK:                   # timed out waiting for a peer
                if RELAY_WAIT.get(connid, (None,))[0] is c:
                    del RELAY_WAIT[connid]
                    PENDING_RELAY.pop(connid, None)
                    c.close()
            return
        ack = RLY.pack(0x0100, 0, RLY_RESULT, 4) + struct.pack("<I", 0)
        try:
            peer.sendall(ack)
            c.sendall(ack)
        except OSError:
            peer.close()
            c.close()
            ev.set()
            return
        log("relay paired %08x" % connid, addr)
        ev.set()
        _splice(peer, c)
    except OSError:
        try:
            c.close()
        except OSError:
            pass


def relay_server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", RELAY_PORT))
    s.listen(32)
    while True:
        c, a = s.accept()
        threading.Thread(target=relay_leg, args=(c, a), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=udp_server, daemon=True).start()
    threading.Thread(target=relay_server, daemon=True).start()
    log("NAT server: http :%d, udp :%d, relay(tcp) :%d, advertising %s" % (HTTP_PORT, NAT_PORT, RELAY_PORT, PUBLIC_IP))
    http_server()
