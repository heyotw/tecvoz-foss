# Protocol notes

Reverse-engineered for interoperability: these notes describe how the stock viewer app (TW Viewer 1.5.7, a
rebranded TVT client) talks to its P2P / NAT traversal server, so `natserver.py` can stand in for the
vendor server that went offline. No vendor code or binaries are included in this repository.

## Background
- The app's P2P code is a native library (`libNatTraveral.so`, 32-bit ARM only). It still carries symbols and
  DWARF debug info, so the struct, field and enum names below are the original ones.
- The vendor host `www.admtecvozp2p.com.br` still resolves but stopped answering (seen 2026-11-24).
- The app's NAT server is chosen from a fixed built-in list (no free-text entry). A hidden settings menu
  appears when entering User `natsetting` / Password `haha123` on the Add Device screen.
- The Add Device screen silently does nothing unless the Nickname field is filled.

## 1. Server list (HTTP, TCP 80)
```
GET /NatServer/CNatServerList.xml?SN=<SN>&CT=AND&VER=1.5.7&APPID=AND%5FM%5FPH%5FTWViewer&APPUSERID=<32 hex>
Host: www.admtecvozp2p.com.br
```
Reply accepted by the app:
```xml
<ServerList><Item><Addr>IP</Addr><Port>8989</Port><TestPort>8990</TestPort></Item></ServerList>
```

Recorders may use `GET /NatServer/NatServerList.xml` (no leading `C`). A public boot log from a related
recorder (Provision-ISR SA-8200AHD-2L(MM), port 8989) shows this path, but its download failed. The reply format
recorders expect is unconfirmed; `natserver.py` returns the same list on both paths.
Source: https://github.com/0xdvir/prov_dvr_hack (`serial_print.txt`, lines 2567 and 3061)

## 2. Reliable UDP (`CNatUdt`)
24-byte little-endian header (`_udp_wrapper_head`):
```
category u8 | cmdId u8 (0 SYN, 1 DATA, 2 ACK, 3 RST) | optionEnable u8 (=1) | reserved u8 |
connectionID u32 | sendIndex u32 | recvIndex u32 | seqNum u32 | ackNum u32
```
- A peer only accepts packets whose `connectionID` equals its own initial sequence number
  (`IsMineDatagram`), so the server echoes the client's id in everything it sends.
- SYN payload is `fe fe 00 01` (protocolTag 0xfefe + version). Max payload 1476 bytes.
- Handshake: client `SYN(seq=C)` -> server `SYN(seq=S, ack=C)` -> client is connected; server data starts at S+1.
- ACK: `ackNum` = next expected seq - 1, optionally followed by u32 out-of-order seqs. Heartbeats are ACKs.
- Client sends `RST` when it is done or gives up.

## 3. Message framing (`CNatDataBlockParser`)
`u16 version (0x0100) | u16 options (bEncrypted bit) | i32 length` followed by an XML document (length <= 1023).

## 4. Commands
```xml
<Nat version="0.4.0.1"><Cmd id="N"> ...fields... </Cmd></Nat>
```
`NatTraversalCmdId` (reply id = request id + 10000):

| id | command | id | command |
|---|---|---|---|
| 1 | HEARTBEAT | 10004 | CLIENT_CONNECT_RELAY |
| 2 | DEVICE_UNREGISTER | 10005 | NOTIFY_CONNECT_RELAY |
| 10001 | DEVICE_REGISTER | 10006 | FETCH_DEVICE |
| 10002 | CLIENT_CONNECT_P2P | 10007 | DEVICE_MODIFY |
| 10003 | NOTIFY_CONNECT_P2P | | |

`TraversalReplyStatus`: 0 OK, 1 UNKNOWN, 2 DEVICE_OFFLINE, 3 DEVICE_REGISTERED, 4 SERVER_OVERLOAD,
5 DEVICE_NO_RELAY, 6 PEER_INVALID.

App-side commands (app -> server):

| command | request fields | reply fields |
|---|---|---|
| FETCH_DEVICE | RequestSeq, DeviceNo | RequestSeq, Status; if 0: DevicePeerIp (dotted), DevicePeerPort, CanRelay, [NatType], [UpnpPort], [ExtraInfo] |
| CLIENT_CONNECT_P2P | RequestSeq, DeviceNo, NatType, P2PVersion, ConnectionId | RequestSeq, Status; if 0: DevicePeerIp (dotted), DevicePeerPort, NatType, [RefuseRelay], [UpnpPort] |
| CLIENT_CONNECT_RELAY | RequestSeq, DeviceNo | RequestSeq, Status, RelayServerIp, RelayServerPort, RelayConnectionId |

Recorder-side commands (recorder <-> server), from static analysis of the SA-16400SH 3.4.3 and
SA-8200AHD 3.4.5 firmware and cross-checked against the app library; **not yet confirmed against a real
TW-E304**, whose binary shares the same tag set but lacks the bare `PeerIp`/`PeerPort` strings:

| command | request (recorder -> server) | reply (server -> recorder) |
|---|---|---|
| DEVICE_REGISTER | RequestSeq, DeviceNo (<=63), P2PVersion (`N.N`), [RefuseRelay], [NatType], [UpnpPort], [SessionId], ExtraInfo (CDATA) | RequestSeq, Status; if 0: PeerIp (recorder's public addr), PeerPort, [SessionId] |
| DEVICE_MODIFY (fw 3.4.5 only) | RequestSeq, DeviceNo, changed subset of RefuseRelay/NatType/UpnpPort/ExtraInfo | RequestSeq, Status |
| HEARTBEAT | DeviceNo (no RequestSeq) | none (UDT ACK only) |
| NOTIFY_CONNECT_P2P | (server push) RequestSeq, RequestPeerIp (dotted), RequestPeerPort, NatType, P2PVersion, ConnectionId | RequestSeq, Status |
| NOTIFY_CONNECT_RELAY | (server push) RequestSeq, RelayServerIp, RelayServerPort, RelayConnectionId | RequestSeq, Status |

- DEVICE_UNREGISTER (id 2) has no XML form; a UDT `RST` or silence means the recorder is gone.
- Version attribute: the recorder parser requires only that it exist (SA) or be four numeric parts (fw/app),
  so a constant `0.4.0.1` in every reply is accepted by all. Server->recorder replies don't use the value.
- The recorder pushes only when REGISTERED; forward NOTIFY_* only after answering its DEVICE_REGISTER with
  Status 0. A register with no reply is retried forever (60 s / ~10 s).

## 5. Relay datapath (plain TCP, separate port)

When P2P hole punching can't be used, both peers fall back to a relay the server runs on a **separate TCP
port** (not the UDP signalling port). The server hands both sides the same `RelayConnectionId` (to the app in
`CLIENT_CONNECT_RELAY` reply, to the recorder in `NOTIFY_CONNECT_RELAY`), each dials `RelayServerIp:RelayServerPort`,
and the server pairs the two legs by that id and forwards bytes between them. This leg is **not** `CNatUdt` and
carries no XML; it is a raw TCP stream with an 8-byte frame header (`_relay_cmd_header_`, little-endian):

```
u16 version (0x0100) | u8 option | u8 cmdID | u32 cmdDataSize
```
followed by `cmdDataSize` payload bytes. `cmdID`: 0 = REGISTER (endpoint -> server, sent right after connect),
1 = RESULT (server -> endpoint), 3 = DATA (media). The REGISTER body is `_relay_cmd_connect_data_` (9 bytes):

```
u32 connectionID | u32 deviceNo | u8 role   (role 1 = app leg, 0 = device leg)
```
The server replies with a RESULT frame whose 4-byte body is a status `u32` (0 = paired), then splices every
later DATA frame between the two paired sockets untouched. From `CRelayObj` (`Initial`/`ConnectServer`/`HandleRecv`/
`Send`) in the recorder firmware and the matching `_relay_*` DWARF structs; `role`/`deviceNo` offsets are DWARF-confirmed.

## Status
- Verified against the real app: server list, UDP handshake, FETCH_DEVICE and an "offline" reply.
- Implemented from firmware analysis (not yet seen against a real recorder): DEVICE_REGISTER, DEVICE_MODIFY,
  the P2P connect rendezvous (CLIENT/NOTIFY_CONNECT_P2P) and the TCP relay datapath (CLIENT/NOTIFY_CONNECT_RELAY
  + the relay splice). All covered by `test_natserver.py`.
- Access control: `natserver.py` only brokers recorders registered with it, gates on an optional serial
  allowlist (`NAT_ALLOW_SNS`), and the relay only accepts `RelayConnectionId`s it issued (no open relay).
  The recorder's own login still guards the video stream.
- To do: confirm the whole chain with a real TW-E304 (register -> connect -> a real video stream); verify the
  derived reply tag spellings (`ConnectionId`, `DevicePeerIp/Port`, `RequestPeerIp/Port`) against a capture.

## Test setup used
Android 11 in Docker (redroid) on an x86 cloud VM, with `libndk_translation` for 32-bit ARM
(ayasa520/redroid-script `-a 11.0.0 -n`). ARM cloud VMs (Ampere/T2A) cannot run 32-bit ARM code.
The container's traffic to the vendor IP was redirected to the test server with:
`iptables -t nat -I PREROUTING -s 172.17.0.0/16 -d 129.159.51.100 -j DNAT --to-destination 172.17.0.1`

## Tools
`tools/Decomp.java` (Ghidra headless: decompile functions by regex) and `tools/strs.py` (resolve
position-independent string references in that output; Ghidra image base 0x10000).
