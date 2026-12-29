# webrtc-obfs (`mihomo-zerodep`)

Zero-dependency Go `net.PacketConn` wrapper providing RFC 7983 WebRTC framing (STUN, DTLS 1.2, SRTP `AEAD_AES_128_GCM`) with active-probe defense, VP8/Opus RTP shaping, and `>640B` VP8 datagram splitting.

This branch (`mihomo-zerodep`) replaces all external dependencies (`pion/dtls`, `pion/stun`, `golang.org/x/crypto`) with a fixed, stdlib-only browser-like DTLS 1.2 profile (`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `X25519`, ephemeral ECDSA P-256 cert, stateless `HelloVerifyRequest` cookie, `extended_master_secret`, `use_srtp` `0x0007`).

For the full `pion/dtls`-based implementation (including RTCP/TWCC compound reports, TOTP backup port hopping, and wire tracing), see `main`.

## Dependencies

None (Go standard library only, `go 1.25.0`).

## Binary size

Measured with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath` (`go tool nm -size`) with both `ReadFrom` and `WriteTo` linked for client and server:

- compiled `webrtc-obfs` symbols (client + server, incl. idle Opus keepalive): **`65,348 bytes` (`63.82 KB`)**
- largest symbols: `dtlsLiteServer.handle` (`10.7 KB`), `dtlsLiteClient.handle` (`9.0 KB`), `ServerPacketConn.ReadFrom` (`4.8 KB`), `ClientPacketConn.ensureConnected` (`2.6 KB`), `wrapRTP` (`2.4 KB`)
- no external dependencies (`crypto/x509`, `ecdh`, `ecdsa`, `aes`, `cipher`, `hmac`, `sha1`, `sha256`, and `crc32` are all Go stdlib and typically already linked by consumers like mihomo)

## Usage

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

- `stun.go`: STUN Binding request/response, `MESSAGE-INTEGRITY`, `FINGERPRINT`, `XOR-MAPPED-ADDRESS` (IPv4/IPv6), `DeriveSTUNSecret`
- `dtls_lite.go`: minimal stdlib-only DTLS 1.2 handshake and `EXTRACTOR-dtls_srtp` key exporter
- `srtp.go`: `AEAD_AES_128_GCM` SRTP/SRTCP cipher, 32-bit ROC tracking, 128-packet anti-replay window
- `rtp_lite.go`: VP8 (PT 96) / Opus (PT 111) RTP framing with `0xBEDE` extensions
- `frag.go`: VP8 RTP datagram splitting (`>640B`) and bounded out-of-order reassembly
- `conn.go`: `ServerPacketConn` / `ClientPacketConn` RFC 7983 demux, strict STUN HMAC gate, 15s migration alias on port hop, 5s IP grace window

## Verification

```sh
go vet ./...
go test -race -v ./...
```

## License

MIT
