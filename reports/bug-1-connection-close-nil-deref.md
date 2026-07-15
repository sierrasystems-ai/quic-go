# Nil-pointer dereference while packing CONNECTION_CLOSE

## Affected software

- **Library:** `github.com/quic-go/quic-go`
- **Confirmed version:** master at `3354ecf0bc6f7b7e781426dee9965233bb3a8fd3`
- **Class:** nil-pointer dereference resulting in process termination
- **Trigger:** authenticated QUIC packets from a remote peer
- **Location:** `packetPacker.packConnectionClose` -> `packetPacker.getLongHeader` -> `sentPacketHandler.PeekPacketNumber`

## Summary

When a not-yet-confirmed connection is closed, quic-go attempts to coalesce a
`CONNECTION_CLOSE` frame at every encryption level whose sealer is still
available. The close path assumes that an available sealer implies that the
corresponding packet-number space still exists.

That invariant can be false for the Handshake level. Handshake confirmation
drops the Handshake packet-number space while the Handshake sealer can remain
available for a short period. If a peer causes connection teardown during this
window, `packConnectionClose` asks for a Handshake packet number and
`PeekPacketNumber` dereferences a nil `*packetNumberSpace`.

The included reproducer reaches this state solely by delivering packets to a
real quic-go server. It does not read or mutate the server's connection,
packet-packer, crypto, or ACK-handler state.

## Crash signature

```text
panic: runtime error: invalid memory address or nil pointer dereference
[signal SIGSEGV: segmentation violation code=0x1 addr=0x60]

sentPacketHandler.PeekPacketNumber
packetPacker.getLongHeader
packetPacker.packConnectionClose
packetPacker.PackConnectionClose
Conn.sendConnectionClose
Conn.handleCloseError
Conn.run
```

The `0x60` fault address is the offset of the packet-number generator within a
nil Handshake packet-number space.

## Root cause

1. `packConnectionClose` iterates Initial, Handshake, 0-RTT, and 1-RTT.
2. It skips a level only when its sealer returns `ErrKeysDropped` or
   `ErrKeysNotYetAvailable`.
3. Building a Handshake long header calls
   `sentPacketHandler.PeekPacketNumber(EncryptionHandshake)`.
4. `DropPackets(EncryptionHandshake)` sets `handshakePackets = nil` when the
   handshake is confirmed.
5. `PeekPacketNumber` calls `pnSpace.pns.Peek()` without checking whether
   `pnSpace` is nil.

An available Handshake sealer therefore does not guarantee an available
Handshake packet-number space.

## Network-only reproduction

The reproducer is intentionally stored under `internal/testdata` so it is not
selected by normal `go test ./...` runs. It is self-contained in
`internal/testdata/bug1/bug1_network_test.go`: the test starts a normal quic-go
UDP listener and drives it with a minimal hostile TLS peer.

Run:

```bash
go test -run '^TestNetworkTrigger_ConnectionCloseNilDeref$' -count=1 -v ./internal/testdata/bug1
```

Expected result on the confirmed master revision:

```text
panic: runtime error: invalid memory address or nil pointer dereference
[signal SIGSEGV: segmentation violation code=0x1 addr=0x60]
...
internal/ackhandler.(*sentPacketHandler).PeekPacketNumber
packetPacker.getLongHeader
packetPacker.packConnectionClose
Conn.sendConnectionClose
Conn.handleCloseError
Conn.run
```

The trigger is deterministic and requires a single network exchange. The
hostile peer puts two CRYPTO frames in its final authenticated Handshake packet:
the contiguous final TLS bytes and one byte of data at a future offset, leaving
a one-byte gap. The server completes TLS while processing the first frame, then
finds queued data when it finishes the Handshake CRYPTO stream. This drops the
Handshake packet-number space but returns an error before discarding the
Handshake sealer, and packing the resulting local `CONNECTION_CLOSE` crashes.

The target is influenced only through its UDP socket; internal packages are
used only by the peer to construct and authenticate wire packets.

## Impact

A remote peer capable of completing the cryptographic handshake can terminate
the process hosting a quic-go endpoint. Applications sharing a process across
many QUIC connections are exposed to denial of service.

## Suggested fix

Before packing a non-1-RTT close packet, skip the encryption level when its
packet-number space has already been dropped. For example, expose a
`HasPacketNumberSpace` query from the sent-packet handler and guard the long
header path:

```go
if encLevel != protocol.Encryption1RTT && !p.pnManager.HasPacketNumberSpace(encLevel) {
	continue
}
```

The guard needs to cover Initial, Handshake, and 0-RTT close packets without
changing the always-present 1-RTT packet-number space behavior.
