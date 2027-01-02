# webrtc-obfs

Universal RFC 7983 WebRTC framing layer (`STUN` + `DTLS 1.2` + `SRTP AEAD_AES_128_GCM`) for **any** Go `net.PacketConn` / UDP protocol (Hysteria 2, WireGuard, TUIC, KCP, raw QUIC).

Includes active-probe defense (fail-closed STUN HMAC gate), VP8/Opus RTP shaping, randomized VP8 fragmentation (`< 689B` mobile-safe packets), RFC 3550 padding, adaptive reverse VP8 cover traffic, RTCP/TWCC feedback, and TOTP backup port hopping.

See [SPEC.md](SPEC.md) for the exact wire format and test vectors. Extracted from [Aetheria](https://github.com/nxvr443/Aetheria).

## Branches

| Branch | Dependencies | Notes |
| :--- | :--- | :--- |
| `main` | `pion/stun/v3`, `golang.org/x/crypto`, vendored `internal/pion-dtls` | Full-featured framing, RTCP/TWCC, session rotation, adaptive reverse VP8 cover |
| `mihomo-zerodep` | Go 1.20+ stdlib only | Minimal zero-dep implementation (~40–120 KB stripped), used in `MetaCubeX/mihomo` |

## Usage

```go
go get github.com/nxvr443/webrtc-obfs
```

Wrap any `net.PacketConn` on server and client:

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

## Interop

- [Aetheria](https://github.com/nxvr443/Aetheria) (`v2.2.8+`, reference server and Windows/Android clients)
- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) (`Alpha`, `obfs: webrtc`, PR `#3704` & `#3738`)
- Hiddify (`obfs: webrtc` and UDP `finalmask`)

## Layout

- `SPEC.md`: wire protocol specification and test vectors
- `config.go`: configuration types, constants, and `DeriveSTUNSecret`
- `dtls.go`: ephemeral ECDSA certificates, demux conn, DTLS helpers
- `srtp.go`: `AEAD_AES_128_GCM` SRTP/SRTCP cipher, ROC tracking, anti-replay
- `rtp.go`: VP8/Opus RTP framing, RTCP compound reports, TWCC, adaptive reverse cover
- `frag.go`: randomized VP8 RTP splitting (`maxRTPFragPayload = 639`) and out-of-order reassembly
- `stun.go`: STUN Binding helpers and session state
- `blackhole.go`: reactive silent-drop detection and TOTP backup port hopping
- `server.go`: `ServerPacketConn`, demultiplexing, rate limits, 5s IP grace window
- `client.go`: `ClientPacketConn`, handshake, keepalives, socket migration
- `wiretrace.go`: optional wire packet dissection tracer

## License

MIT (Copyright 2026 nxvr443)
