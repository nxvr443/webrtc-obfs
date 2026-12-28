# webrtc-obfs

Standalone Go `net.PacketConn` wrapper providing RFC 7983 WebRTC framing (STUN, DTLS 1.2, SRTP `AEAD_AES_128_GCM`) with active-probe defense, VP8/Opus RTP shaping, RTCP/TWCC feedback, and reactive TOTP backup port hopping.

Extracted from [Aetheria](https://github.com/nxvr443/Aetheria).

## Dependencies

`github.com/pion/stun/v3`, `golang.org/x/crypto`, and the Go standard library (with the patched `pion/dtls/v3 v3.1.16` vendored under `internal/pion-dtls` so no `replace` directive is required by consumers).

## Usage

```go
go get github.com/nxvr443/webrtc-obfs
```

```go
// Server
wrapped := webrtcobfs.WrapServerPacketConnWithConfig(udpConn, webrtcobfs.ServerConfig{
    Strict:      true,
    STUNSecrets: []string{webrtcobfs.DeriveSTUNSecret("shared-secret")},
})

// Client
wrapped := webrtcobfs.WrapClientPacketConnWithConfig(udpConn, webrtcobfs.ClientConfig{
    STUNSecret: webrtcobfs.DeriveSTUNSecret("shared-secret"),
})
```

## Layout

- `config.go`: configuration types, constants, and `DeriveSTUNSecret`
- `dtls.go`: ephemeral ECDSA certificates, demux conn, DTLS helpers
- `srtp.go`: `AEAD_AES_128_GCM` SRTP/SRTCP cipher, ROC tracking, anti-replay
- `rtp.go`: VP8/Opus RTP framing, RTCP compound reports, TWCC feedback
- `frag.go`: VP8 RTP datagram splitting (`>640B`) and bounded out-of-order reassembly
- `stun.go`: STUN Binding request/response helpers and session state
- `blackhole.go`: reactive silent-drop detection and TOTP backup port hopping
- `server.go`: `ServerPacketConn`, demultiplexing, rate limits, 5s IP grace window
- `client.go`: `ClientPacketConn`, handshake, keepalives, socket migration
- `wiretrace.go`: optional wire packet dissection tracer

## License

MIT
