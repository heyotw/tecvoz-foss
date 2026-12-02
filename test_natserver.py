"""Self-check: play the app's side (captured from TW Viewer 1.5.7) against natserver.py over UDP."""
import os, re, socket, struct, threading, time

os.environ.update(NAT_PORT="18989", NAT_HTTP_PORT="18080", NAT_RELAY_PORT="18988")
import natserver as n

SRV = ("127.0.0.1", 18989)
RELAY = ("127.0.0.1", 18988)
_started = False


def _server():
    global _started
    if not _started:
        threading.Thread(target=n.udp_server, daemon=True).start()
        threading.Thread(target=n.relay_server, daemon=True).start()
        time.sleep(0.2)
        _started = True


def _session(cid):
    """Open one reliable-UDP session (SYN handshake); return (socket, server seq)."""
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(2)
    c.sendto(n.HDR.pack(2, n.SYN, 1, 0, cid, 0, 0, cid, 0) + n.SYN_TAG, SRV)
    cat, cmd, _, _, rcid, _, _, sseq, ack = n.HDR.unpack_from(c.recv(2048))
    assert (cat, cmd, rcid, ack) == (2, n.SYN, cid, cid)
    return c, sseq


def _cmd(c, cid, sseq, xml, idx=1):
    """Send one XML block on the session and return the server's reply block body."""
    pkt = xml.encode() + b"\0"
    c.sendto(n.HDR.pack(2, n.DATA, 1, 0, cid, idx, idx, cid + idx, sseq)
             + n.BLK.pack(0x100, 0, len(pkt)) + pkt, SRV)
    got = {}
    while not (n.DATA in got and n.ACK in got):
        d = c.recv(2048)
        h = n.HDR.unpack_from(d)
        got[h[1]] = (h, d[n.HDR.size:])
    assert got[n.ACK][0][8] == cid + idx                     # server acked our data
    p = got[n.DATA][1]
    _ver, _, ln = n.BLK.unpack_from(p)
    return p[n.BLK.size:n.BLK.size + ln]


def test_fetch_unregistered_device_is_offline():
    _server()
    c, sseq = _session(0x0EF6C10A)
    body = _cmd(c, 0x0EF6C10A, sseq,
                '<Nat version="0.4.0.1"><Cmd id="10006"><RequestSeq>1</RequestSeq><DeviceNo>N00000000TST</DeviceNo></Cmd></Nat>')
    assert b'<Cmd id="20006"><RequestSeq>1</RequestSeq><Status>2</Status>' in body, body


def test_register_then_fetch_and_modify():
    _server()
    sn = "N05A40000DEV"
    # 1. a recorder registers; its public address is this socket's UDP source
    rec, rseq = _session(0x11110001)
    reg = _cmd(rec, 0x11110001, rseq,
               '<Nat version="0.4.0.1"><Cmd id="10001"><RequestSeq>7</RequestSeq><DeviceNo>%s</DeviceNo>'
               '<P2PVersion>0.1</P2PVersion><ExtraInfo><![CDATA[hello]]></ExtraInfo></Cmd></Nat>' % sn)
    assert b'<Cmd id="20001"><RequestSeq>7</RequestSeq><Status>0</Status>' in reg, reg
    assert b"<PeerIp>127.0.0.1</PeerIp>" in reg and b"<PeerPort>" in reg and b"<SessionId>" in reg, reg
    assert sn in n.DEVICES

    # 2. an app fetches it: now OK, with the recorder's address echoed back
    app, aseq = _session(0x22220002)
    f = _cmd(app, 0x22220002, aseq,
             '<Nat version="0.4.0.1"><Cmd id="10006"><RequestSeq>2</RequestSeq><DeviceNo>%s</DeviceNo></Cmd></Nat>' % sn)
    assert b'<Cmd id="20006"><RequestSeq>2</RequestSeq><Status>0</Status>' in f, f
    assert b"<DevicePeerIp>127.0.0.1</DevicePeerIp>" in f and b"<CanRelay>1</CanRelay>" in f, f
    assert b"<ExtraInfo>hello</ExtraInfo>" in f, f

    # 3. the recorder changes its extra info (fw 3.4.5 DEVICE_MODIFY); server acks 20007
    m = _cmd(rec, 0x11110001, rseq,
             '<Nat version="0.4.0.1"><Cmd id="10007"><RequestSeq>8</RequestSeq><DeviceNo>%s</DeviceNo>'
             '<RefuseRelay>1</RefuseRelay></Cmd></Nat>' % sn, idx=2)
    assert b'<Cmd id="20007"><RequestSeq>8</RequestSeq><Status>0</Status>' in m, m
    # relay now refused, so a later fetch reports CanRelay 0
    f2 = _cmd(app, 0x22220002, aseq,
              '<Nat version="0.4.0.1"><Cmd id="10006"><RequestSeq>3</RequestSeq><DeviceNo>%s</DeviceNo></Cmd></Nat>' % sn, idx=2)
    assert b"<CanRelay>0</CanRelay>" in f2, f2


def _recv_push(c):
    """Read one server-initiated DATA block (a NOTIFY push) on a session socket."""
    while True:
        d = c.recv(2048)
        h = n.HDR.unpack_from(d)
        if h[1] == n.DATA:
            p = d[n.HDR.size:]
            _v, _, ln = n.BLK.unpack_from(p)
            return p[n.BLK.size:n.BLK.size + ln]


def _rn(s, k):
    buf = b""
    while len(buf) < k:
        buf += s.recv(k - len(buf))
    return buf


def _register(cid, sn, seq=1):
    rec, rseq = _session(cid)
    reg = _cmd(rec, cid, rseq,
               '<Nat version="0.4.0.1"><Cmd id="10001"><RequestSeq>%d</RequestSeq><DeviceNo>%s</DeviceNo>'
               '<P2PVersion>1.0</P2PVersion></Cmd></Nat>' % (seq, sn))
    assert b'<Status>0</Status>' in reg, reg
    return rec


def test_connect_p2p_notifies_both_sides():
    _server()
    sn = "N05A40000P2P"
    rec = _register(0x33330001, sn)
    app, aseq = _session(0x44440002)
    rep = _cmd(app, 0x44440002, aseq,
               '<Nat version="0.4.0.1"><Cmd id="10002"><RequestSeq>5</RequestSeq><DeviceNo>%s</DeviceNo>'
               '<NatType>0</NatType><P2PVersion>1.0</P2PVersion><ConnectionId>12345</ConnectionId></Cmd></Nat>' % sn)
    # app gets the recorder's public address back
    assert b'<Cmd id="20002"><RequestSeq>5</RequestSeq><Status>0</Status>' in rep, rep
    assert b"<DevicePeerIp>127.0.0.1</DevicePeerIp>" in rep and b"<DevicePeerPort>" in rep, rep
    # recorder is pushed a NOTIFY carrying the app's public address + the same ConnectionId
    push = _recv_push(rec)
    assert b'<Cmd id="10003">' in push and b"<RequestPeerIp>127.0.0.1</RequestPeerIp>" in push, push
    assert b"<ConnectionId>12345</ConnectionId>" in push, push

    # unknown device -> offline, no push
    app2, a2seq = _session(0x44440003)
    rep2 = _cmd(app2, 0x44440003, a2seq,
                '<Nat version="0.4.0.1"><Cmd id="10002"><RequestSeq>6</RequestSeq><DeviceNo>N00000000XXX</DeviceNo>'
                '<NatType>0</NatType><P2PVersion>1.0</P2PVersion><ConnectionId>1</ConnectionId></Cmd></Nat>')
    assert b'<Cmd id="20002"><RequestSeq>6</RequestSeq><Status>2</Status>' in rep2, rep2


def test_connect_relay_pairs_and_forwards():
    _server()
    sn = "N05A40000RLY"
    rec = _register(0x55550001, sn)
    app, aseq = _session(0x66660002)
    rep = _cmd(app, 0x66660002, aseq,
               '<Nat version="0.4.0.1"><Cmd id="10004"><RequestSeq>9</RequestSeq><DeviceNo>%s</DeviceNo></Cmd></Nat>' % sn)
    assert b'<Cmd id="20004"><RequestSeq>9</RequestSeq><Status>0</Status>' in rep, rep
    assert b"<RelayServerIp>127.0.0.1</RelayServerIp>" in rep and b"<RelayServerPort>18988</RelayServerPort>" in rep, rep
    cid = int(re.search(r'<RelayConnectionId>(\d+)</RelayConnectionId>', rep.decode()).group(1))
    # recorder is pushed NOTIFY_CONNECT_RELAY with the same RelayConnectionId
    push = _recv_push(rec)
    assert b'<Cmd id="10005">' in push and ("<RelayConnectionId>%d</" % cid).encode() in push, push

    # both legs TCP-connect and REGISTER with that id (role 1 = app, 0 = device)
    def leg(role):
        s = socket.create_connection(RELAY)
        s.sendall(n.RLY.pack(0x0100, 0, n.RLY_REGISTER, 9) + struct.pack("<IIB", cid, 0, role))
        return s
    a, b = leg(1), leg(0)
    for s in (a, b):                                   # each gets RESULT cmdID=1, status 0
        _v, _o, cmd, ln = n.RLY.unpack(_rn(s, n.RLY.size))
        assert (cmd, ln) == (n.RLY_RESULT, 4), (cmd, ln)
        assert struct.unpack("<I", _rn(s, 4))[0] == 0
    # once paired, the server splices raw bytes both ways
    a.sendall(b"video-bytes-A")
    assert _rn(b, 13) == b"video-bytes-A"
    b.sendall(b"ack-B")
    assert _rn(a, 5) == b"ack-B"
    a.close(); b.close()

    # an unissued RelayConnectionId is rejected (no open relay for strangers)
    bad = socket.create_connection(RELAY)
    bad.sendall(n.RLY.pack(0x0100, 0, n.RLY_REGISTER, 9) + struct.pack("<IIB", 0xDEADBEEF, 0, 1))
    assert bad.recv(16) == b"", "unissued id must be dropped"
    bad.close()


def test_http():
    import tempfile, urllib.request, urllib.error
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, ".well-known/acme-challenge"))
    tok = "abcDEF123_-xyz789abc"
    open(os.path.join(d, ".well-known/acme-challenge", tok), "w").write(tok + ".thumb")
    n.ACME_DIR = d
    threading.Thread(target=n.http_server, daemon=True).start()
    time.sleep(0.2)
    base = "http://127.0.0.1:18080/.well-known/acme-challenge/"
    assert urllib.request.urlopen(base + tok).read() == (tok + ".thumb").encode()
    try:
        urllib.request.urlopen(base + "..%2f..%2f..%2fetc%2fpasswd")
        assert False, "traversal must 404"
    except urllib.error.HTTPError as e:
        assert e.code == 404

    # same server: app and recorder server-list paths return the same list
    root = "http://127.0.0.1:18080/NatServer/"
    app, rec = (urllib.request.urlopen(root + p).read() for p in ("CNatServerList.xml?SN=X", "NatServerList.xml"))
    assert app == rec and b"<Port>18989</Port>" in rec


if __name__ == "__main__":
    test_fetch_unregistered_device_is_offline()
    test_register_then_fetch_and_modify()
    test_connect_p2p_notifies_both_sides()
    test_connect_relay_pairs_and_forwards()
    test_http()
    print("ok")
