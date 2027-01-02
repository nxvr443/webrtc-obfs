# webrtc-obfs Wire Specification (v1)

Protocol specification for `webrtc-obfs`, a transport-agnostic RFC 7983 WebRTC framing layer that wraps arbitrary UDP datagrams (Hysteria 2, WireGuard, TUIC, KCP, raw QUIC) in authenticated STUN, DTLS 1.2, and SRTP (`AEAD_AES_128_GCM`).

## 1. RFC 7983 Demultiplexing

Dispatch incoming UDP datagrams by their first byte `b0`:

| `b0` range | Layer |
| :--- | :--- |
| `0..3` | STUN (RFC 5389 / 8445) |
| `20..63` | DTLS 1.2 (RFC 6347 / 5764) |
| `128..191` | SRTP / SRTCP (RFC 3550 / 7714) |
| `64..127`, `192..255` | Raw QUIC (accepted only when `strict: false`; silently dropped in `strict: true`) |

## 2. STUN Secret Derivation & Active-Probe Gate

Derive the short-term STUN `MESSAGE-INTEGRITY` password from the shared secret:

```text
stun_secret = hex(HMAC-SHA256(key="aetheria-webrtc-stun-v1", msg=shared_secret))
```

Test vector:
- `shared_secret`: `"test-secret"`
- `stun_secret`: `"d0c693168e94a5cf971392cb3b51d19d3affe73539c00eb6a0e8d52d677b3f85"`

Client sends a STUN Binding Request (`0x0001`) with `USERNAME`, `PRIORITY`, `ICE-CONTROLLING`, `MESSAGE-INTEGRITY` (keyed with `stun_secret`), and `FINGERPRINT`.
The server validates `MESSAGE-INTEGRITY` against its configured secrets before replying with Binding Success (`0x0101`) or allocating DTLS state. Unauthorized probes receive no response.

## 3. DTLS 1.2 Handshake & SRTP Key Export

- Protocol: DTLS 1.2 over the same UDP 5-tuple, `use_srtp` profile `SRTP_AEAD_AES_128_GCM` (`0x0007`).
- Certificates: ephemeral ECDSA P-256 self-signed certificates generated per session (no CA check at Layer 0; inner protocol TLS handles peer authentication).
- Keying material export (RFC 5764 / RFC 7714):
  - Label: `"EXTRACTOR-dtls_srtp"`
  - Client write key (16B), Server write key (16B), Client write salt (12B), Server write salt (12B).
- Nonce (RFC 7714 Section 8.1):
  - `nonce[0..11] = salt[0..11] XOR (0x0000 || SSRC[4] || ROC[4] || SEQ[2])`
- AAD: full unencrypted RTP header + RFC 5285 one-byte header extension.
- Tag length: 16 bytes.
- Anti-replay window: 2048 packets per SSRC with RFC 3711 Section 3.3.1 ROC estimation.

## 4. RTP Framing

### Payload types & clocks
- VP8 video: `PT = 96`, 90 kHz clock (~30 fps = 3000 ticks/frame), MID `"1"`.
- Opus audio: `PT = 111`, 48 kHz clock (50 fps = 960 ticks/frame), MID `"0"`.
- Header extension magic: `0xBEDE` (RFC 5285 one-byte extensions).

### Opus plaintext framing (inside AES-128-GCM)
Byte 0 is the Opus TOC byte:
- `0x78`: carries tunneled payload (`plaintext[1:]`).
- `0xF8`: comfort-noise / VBR keepalive (discard, emits 0 bytes).

### VP8 plaintext framing (inside AES-128-GCM)
Bytes `0..2` are the 3-byte VP8 payload descriptor:
- Byte 0: `0x90` (X=1, S=1 start of partition) or `0x80` (X=1, S=0 continuation slice). Check `(b0 & 0xEF) == 0x80`.
- Byte 1 (extension flags):
  - `0x80`: single unfragmented datagram (`plaintext[3:]`).
  - `0xA0`: temporal static keepalive / cover frame (discard, emits 0 bytes).
  - `0x90`: fragmented datagram (`frag_hdr` at `plaintext[3..4]`, chunk at `plaintext[5:]`).
- Byte 2: PictureID / frame ID (`uint8`).

## 5. VP8 Datagram Fragmentation & Padding

Large datagrams are split before SRTP encryption to keep wire packets strictly under `689` bytes (safe on strict mobile paths):

- Threshold / max slice payload: `maxRTPFragPayload = 639` bytes (with `minRTPFragPayload = 260` bytes).
- Fragment count: `2..15` (`maxRTPFragCount = 15`), randomized per packet with a 35% chance to add an extra slice when size allows.
- Fragment header (`2` bytes at `plaintext[3..4]`):
  - Byte 0: `fragID` (`uint8`)
  - Byte 1: `(fragIdx << 4) | fragTotal` (`4-bit` index, `4-bit` total)
- Reassembly: bounded slot table (`16` slots), `2s` TTL eviction, max reassembled size `2048` bytes, tolerates out-of-order and duplicate slices.
- RFC 3550 padding (`P=1`, header byte 0 bit `0x20`):
  - Receivers MUST strip `padLen = plaintext[len-1]` bytes when `0 < padLen <= len`.
  - Senders MAY append `1..48` padding bytes on fragmented VP8 slices while keeping wire length `< 689` bytes (`payloadLen + padLen <= 639`).

## 6. SRTCP (RFC 7714 Section 9.2)

Wire layout: `Header(8B) || Ciphertext || AuthTag(16B) || ESRTCP_Trailer(4B)`.
- Trailer: `0x80000000 | (srtcpIndex & 0x7FFFFFFF)`.
- Nonce: `salt[0..11] XOR (0x0000 || SenderSSRC[4] || 0x0000 || (0 || srtcpIndex)[4])`.
- AAD: `Header(8B) || ESRTCP_Trailer(4B)`.
- Supports compound SR (`200`) / RR (`201`) + SDES (`202`) and TWCC (`205`).

## 7. Reverse Cover Traffic (Recommended)

- Audio keepalive: 20 ms Opus (`0xF8`) comfort-noise frames during idle gaps.
- Adaptive VP8 cover (`0xA0`): during heavy incoming traffic (`>= 1 Mbps` over 250 ms), scale reverse VP8 cover frames to `55..95 ms`; at `>= 4 Mbps`, scale to `33..60 ms` (`<= 638B` payload). Decay back to idle baseline (`230..399 ms`) after `600 ms` of quiet.

## 8. Interoperability

Compatible implementations:
- [nxvr443/Aetheria](https://github.com/nxvr443/Aetheria) (`v2.2.8+`)
- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) (`Alpha`, `obfs: webrtc`, PR `#3704` & `#3738`)
- Hiddify (`obfs: webrtc` / `finalmask`, omits idle 50 pps keepalive)
