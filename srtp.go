package webrtcobfs

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"golang.org/x/crypto/hkdf"
	"github.com/nxvr443/webrtc-obfs/internal/pion-dtls"
)

// ============================================================================
// RFC 5764 / RFC 7714 DTLS-SRTP AEAD AES-128-GCM Authenticated Encryption & ROC
// ============================================================================

const (
	srtpReplayWindowSize = 2048
	srtpReplayWords      = srtpReplayWindowSize / 64
	maxTrackedSRTPSSRCs  = 64
)

type srtpGCMCipher struct {
	aead cipher.AEAD
	salt [12]byte
}

func newSRTPGCMCipher(masterKey, masterSalt []byte) (*srtpGCMCipher, error) {
	if len(masterKey) != 16 || len(masterSalt) != 12 {
		return nil, fmt.Errorf("webrtc: invalid AES-128-GCM SRTP key/salt length (%d/%d)", len(masterKey), len(masterSalt))
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sc := &srtpGCMCipher{aead: aead}
	copy(sc.salt[:], masterSalt)
	return sc, nil
}

func (sc *srtpGCMCipher) computeNonce(ssrc uint32, roc uint32, seq uint16) [12]byte {
	var nonce [12]byte
	copy(nonce[:], sc.salt[:])
	// RFC 7714 Section 8.1: 00 00 || SSRC (bytes 2..5) || ROC (bytes 6..9) || SEQ (bytes 10..11)
	nonce[2] ^= byte(ssrc >> 24)
	nonce[3] ^= byte(ssrc >> 16)
	nonce[4] ^= byte(ssrc >> 8)
	nonce[5] ^= byte(ssrc)
	nonce[6] ^= byte(roc >> 24)
	nonce[7] ^= byte(roc >> 16)
	nonce[8] ^= byte(roc >> 8)
	nonce[9] ^= byte(roc)
	nonce[10] ^= byte(seq >> 8)
	nonce[11] ^= byte(seq)
	return nonce
}

func (sc *srtpGCMCipher) computeSRTCPNonce(ssrc uint32, srtcpIndex uint32) [12]byte {
	idx := srtcpIndex & 0x7FFFFFFF
	var nonce [12]byte
	copy(nonce[:], sc.salt[:])
	// RFC 7714 Section 9.1: 00 00 || SSRC (bytes 2..5) || 00 00 || 0||SRTCPIndex (bytes 8..11)
	nonce[2] ^= byte(ssrc >> 24)
	nonce[3] ^= byte(ssrc >> 16)
	nonce[4] ^= byte(ssrc >> 8)
	nonce[5] ^= byte(ssrc)
	nonce[8] ^= byte(idx >> 24)
	nonce[9] ^= byte(idx >> 16)
	nonce[10] ^= byte(idx >> 8)
	nonce[11] ^= byte(idx)
	return nonce
}

func (sc *srtpGCMCipher) encrypt(dst, plaintext, aad []byte, ssrc uint32, roc uint32, seq uint16) []byte {
	nonce := sc.computeNonce(ssrc, roc, seq)
	return sc.aead.Seal(dst, nonce[:], plaintext, aad)
}

func (sc *srtpGCMCipher) decrypt(dst, ciphertext, aad []byte, ssrc uint32, roc uint32, seq uint16) ([]byte, error) {
	nonce := sc.computeNonce(ssrc, roc, seq)
	return sc.aead.Open(dst, nonce[:], ciphertext, aad)
}

type srtpRXStream struct {
	initialized bool
	highestIdx  uint64
	replayMask  [srtpReplayWords]uint64
}

// estimateSRTPRoc implements RFC 3711 Section 3.3.1 signed 48-bit index estimation.
func estimateSRTPRoc(roc uint32, highestSeq uint16, seq uint16) uint32 {
	v := roc
	if highestSeq < 32768 {
		if int32(seq)-int32(highestSeq) > 32768 {
			if roc > 0 {
				v = roc - 1
			}
		}
	} else {
		if int32(highestSeq)-32768 > int32(seq) {
			v = roc + 1
		}
	}
	return v
}

func (st *srtpRXStream) checkReplay(candidateIdx uint64) bool {
	if !st.initialized || candidateIdx > st.highestIdx {
		return true
	}
	diff := st.highestIdx - candidateIdx
	if diff >= srtpReplayWindowSize {
		return false
	}
	return (st.replayMask[diff/64] & (uint64(1) << (diff % 64))) == 0
}

func (st *srtpRXStream) commitReplay(candidateIdx uint64) {
	if !st.initialized {
		st.initialized = true
		st.highestIdx = candidateIdx
		st.replayMask[0] = 1
		return
	}
	if candidateIdx > st.highestIdx {
		shift := candidateIdx - st.highestIdx
		if shift >= srtpReplayWindowSize {
			st.replayMask = [srtpReplayWords]uint64{}
		} else {
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			for w := srtpReplayWords - 1; w >= wordShift; w-- {
				src := w - wordShift
				v := st.replayMask[src] << bitShift
				if bitShift != 0 && src > 0 {
					v |= st.replayMask[src-1] >> (64 - bitShift)
				}
				st.replayMask[w] = v
			}
			for w := 0; w < wordShift; w++ {
				st.replayMask[w] = 0
			}
		}
		st.replayMask[0] |= 1
		st.highestIdx = candidateIdx
		return
	}
	diff := st.highestIdx - candidateIdx
	if diff < srtpReplayWindowSize {
		st.replayMask[diff/64] |= uint64(1) << (diff % 64)
	}
}

type srtpContext struct {
	cipher      *srtpGCMCipher
	keyDigest   [32]byte
	rxMu        sync.Mutex
	rxState     map[uint32]*srtpRXStream
	lastUsedSeq []uint32
}

func newSRTPContext(masterKey, masterSalt []byte) (*srtpContext, error) {
	sc, err := newSRTPGCMCipher(masterKey, masterSalt)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(masterKey)
	h.Write(masterSalt)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return &srtpContext{
		cipher:    sc,
		keyDigest: digest,
		rxState:   make(map[uint32]*srtpRXStream),
	}, nil
}

func (sc *srtpContext) decryptRTP(dst, ciphertext, aad []byte, ssrc uint32, seq uint16) ([]byte, error) {
	sc.rxMu.Lock()
	st := sc.rxState[ssrc]
	var candROC uint32
	if st != nil {
		candROC = estimateSRTPRoc(uint32(st.highestIdx>>16), uint16(st.highestIdx), seq)
		candIdx := (uint64(candROC) << 16) | uint64(seq)
		if !st.checkReplay(candIdx) {
			sc.rxMu.Unlock()
			return nil, errSRTPReplay
		}
	}
	sc.rxMu.Unlock()

	plain, err := sc.cipher.decrypt(dst, ciphertext, aad, ssrc, candROC, seq)
	if err != nil {
		return nil, err
	}

	candIdx := (uint64(candROC) << 16) | uint64(seq)
	sc.rxMu.Lock()
	st = sc.rxState[ssrc]
	if st == nil {
		if len(sc.rxState) >= maxTrackedSRTPSSRCs && len(sc.lastUsedSeq) > 0 {
			evict := sc.lastUsedSeq[0]
			sc.lastUsedSeq = sc.lastUsedSeq[1:]
			delete(sc.rxState, evict)
		}
		st = &srtpRXStream{}
		sc.rxState[ssrc] = st
		sc.lastUsedSeq = append(sc.lastUsedSeq, ssrc)
	} else if !st.checkReplay(candIdx) {
		sc.rxMu.Unlock()
		return nil, errSRTPReplay
	}
	st.commitReplay(candIdx)
	sc.rxMu.Unlock()
	return plain, nil
}

type srtpPair struct {
	tx            *srtpContext
	rx            *srtpContext
	prevRx        *srtpContext
	prevRxUntilNs int64
}

func deriveDTLSKeyPair(conn *dtls.Conn, isClient bool) (*srtpPair, error) {
	profile, hasProfile := conn.SelectedSRTPProtectionProfile()
	if !hasProfile || profile != dtls.SRTP_AEAD_AES_128_GCM {
		return nil, fmt.Errorf("webrtc: unsupported or missing SRTP protection profile (%v, %t)", profile, hasProfile)
	}
	state, ok := conn.ConnectionState()
	if !ok {
		return nil, errors.New("webrtc: DTLS connection state unavailable after handshake")
	}
	// RFC 5764 Section 4.2 + RFC 7714 Section 13:
	// client_write_key(16) || server_write_key(16) || client_write_salt(12) || server_write_salt(12)
	ekm, err := state.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", nil, 56)
	if err != nil {
		return nil, fmt.Errorf("webrtc: ExportKeyingMaterial failed: %w", err)
	}
	if len(ekm) != 56 {
		return nil, fmt.Errorf("webrtc: unexpected EKM length %d", len(ekm))
	}
	cliCtx, err := newSRTPContext(ekm[0:16], ekm[32:44])
	if err != nil {
		return nil, err
	}
	srvCtx, err := newSRTPContext(ekm[16:32], ekm[44:56])
	if err != nil {
		return nil, err
	}
	if isClient {
		return &srtpPair{tx: cliCtx, rx: srvCtx}, nil
	}
	return &srtpPair{tx: srvCtx, rx: cliCtx}, nil
}

type clientProtocolMode uint32

const (
	modeUnknown clientProtocolMode = iota
	modeStandardQUIC
	modeWebRTCRTP
)

type clientSessionState uint32

const (
	stateUnknown clientSessionState = iota
	stateSignaled
)

type remoteAddrBox struct {
	addr net.Addr
}

type peerStreamStats struct {
	mu              sync.Mutex
	ssrc            uint32
	baseSeq         uint32
	highestSeq      uint32
	receivedPackets uint32
	lastExpected    uint32
	lastReceived    uint32
	lastSRTS32      uint32
	lastSRNs        int64
	hasTransit      bool
	lastArrivalNs   int64
	lastRTPTS       uint32
	jitter          float64
}

func (p *peerStreamStats) reset() {
	p.mu.Lock()
	atomic.StoreUint32(&p.ssrc, 0)
	p.baseSeq = 0
	p.highestSeq = 0
	p.receivedPackets = 0
	p.lastExpected = 0
	p.lastReceived = 0
	p.lastSRTS32 = 0
	p.lastSRNs = 0
	p.hasTransit = false
	p.lastArrivalNs = 0
	p.lastRTPTS = 0
	p.jitter = 0
	p.mu.Unlock()
}

func (p *peerStreamStats) recordRTP(ssrc uint32, seq uint16, rtpTS uint32, arrivalNs int64, clockRate uint32) {
	p.mu.Lock()
	uSeq := uint32(seq)
	if atomic.LoadUint32(&p.ssrc) != ssrc {
		atomic.StoreUint32(&p.ssrc, ssrc)
		p.baseSeq = uSeq
		p.highestSeq = uSeq
		p.receivedPackets = 1
		p.lastExpected = 0
		p.lastReceived = 0
		p.lastRTPTS = rtpTS
		p.lastArrivalNs = arrivalNs
		p.hasTransit = arrivalNs > 0
		p.jitter = 0
		p.mu.Unlock()
		return
	}
	p.receivedPackets++
	prevLow := p.highestSeq & 0xFFFF
	delta := (uSeq - prevLow) & 0xFFFF
	if delta > 0 && delta < 0x8000 {
		cycles := p.highestSeq & 0xFFFF0000
		if uSeq < prevLow {
			cycles += 0x10000
		}
		p.highestSeq = cycles | uSeq
	}
	if arrivalNs > 0 && clockRate > 0 {
		if !p.hasTransit {
			p.lastArrivalNs = arrivalNs
			p.lastRTPTS = rtpTS
			p.hasTransit = true
		} else {
			// RFC 3550 Section 6.4.1 / A.8 interarrival jitter update
			dArrival := float64(arrivalNs-p.lastArrivalNs) * float64(clockRate) / 1_000_000_000.0
			dRTP := float64(int32(rtpTS - p.lastRTPTS))
			d := dArrival - dRTP
			if d < 0 {
				d = -d
			}
			p.jitter += (d - p.jitter) / 16.0
			p.lastArrivalNs = arrivalNs
			p.lastRTPTS = rtpTS
		}
	}
	p.mu.Unlock()
}

func (p *peerStreamStats) setSR(lsr uint32, recvNs int64) {
	p.mu.Lock()
	p.lastSRTS32 = lsr
	p.lastSRNs = recvNs
	p.mu.Unlock()
}

// snapshotReport computes RFC 3550 Section 6.4.1 / Appendix A.3 report block fields
// (highest extended sequence, 8-bit fraction lost + 24-bit cumulative lost, jitter, LSR, and DLSR).
func (p *peerStreamStats) snapshotReport(nowNs int64) (ssrc, highestSeq, lostWord, jitterTicks, lsr, dlsr uint32) {
	p.mu.Lock()
	ssrc = atomic.LoadUint32(&p.ssrc)
	if ssrc == 0 {
		p.mu.Unlock()
		return 0, 0, 0, 0, 0, 0
	}
	highestSeq = p.highestSeq
	expected := (highestSeq - p.baseSeq) + 1
	received := p.receivedPackets
	cumLost := int32(expected) - int32(received)
	if cumLost > 0x7FFFFF {
		cumLost = 0x7FFFFF
	} else if cumLost < -0x800000 {
		cumLost = -0x800000
	}
	expInterval := expected - p.lastExpected
	rcvInterval := received - p.lastReceived
	p.lastExpected = expected
	p.lastReceived = received
	var fracLost uint8
	if expInterval > 0 {
		lostInterval := int32(expInterval) - int32(rcvInterval)
		if lostInterval > 0 {
			f := (uint32(lostInterval) * 256) / expInterval
			if f > 255 {
				f = 255
			}
			fracLost = uint8(f)
		}
	}
	lostWord = (uint32(fracLost) << 24) | (uint32(cumLost) & 0x00FFFFFF)
	jitterTicks = uint32(p.jitter + 0.5)
	lsr = p.lastSRTS32
	if p.lastSRNs > 0 && nowNs > p.lastSRNs {
		deltaNs := uint64(nowNs - p.lastSRNs)
		dlsr = uint32((deltaNs * 65536) / 1_000_000_000)
	}
	p.mu.Unlock()
	return ssrc, highestSeq, lostWord, jitterTicks, lsr, dlsr
}

type twccSample struct {
	seq    uint16
	recvNs int64
}

// callPersona defines the unique mathematical and statistical profile of a WebRTC session,
// parameterized cryptographically via HKDF to eliminate static server-wide fingerprinting.
type callPersona struct {
	// Marker flush latency jitter (microseconds)
	markerBaseUs   int // 2800..5100 us
	markerJitterUs int // 200..800 us

	// Session rotation range (minutes)
	rotationBaseMin   int // 22..37 minutes
	rotationJitterMin int // 10..21 minutes

	// Speech & VAD acoustic model
	speechActivePct   int // probability of speech vs pause (55..76%)
	speechFramesMin   int // 10..15 frames
	speechFramesMax   int // 26..39 frames
	pauseFramesMin    int // 5..9 frames
	pauseFramesMax    int // 13..20 frames
	syllableFramesMin int // 2..4 frames
	syllableFramesMax int // 6..9 frames

	// Audio energy (RFC 6464 dBov)
	activeDBovMin int // 16..21 dBov
	activeDBovMax int // 38..43 dBov
	noiseDBovMin  int // 51..56 dBov
	noiseDBovMax  int // 64..71 dBov

	// VBR Opus keepalive payload byte ranges
	vbrSpeechMin int // 26..31 bytes
	vbrSpeechMax int // 96..111 bytes
	vbrNoiseMin  int // 4..6 bytes
	vbrNoiseMax  int // 14..18 bytes

	// Video scheduler pacing (milliseconds)
	videoKeepaliveMinMs int // 230..269 ms
	videoKeepaliveMaxMs int // 340..399 ms
	audioGapMinMs       int // 360..399 ms
	audioGapMaxMs       int // 410..459 ms
}

func deriveCallPersona(seed []byte) callPersona {
	if len(seed) == 0 {
		var rnd [32]byte
		_, _ = rand.Read(rnd[:])
		seed = rnd[:]
	}
	kdf := hkdf.New(sha256.New, seed, []byte("aetheria-webrtc-persona-salt-v1"), []byte("call-persona-params"))
	var buf [32]byte
	_, _ = io.ReadFull(kdf, buf[:])

	return callPersona{
		markerBaseUs:        2800 + int(buf[0]%24)*100,
		markerJitterUs:      200 + int(buf[1]%7)*100,
		rotationBaseMin:     22 + int(buf[2]%16),
		rotationJitterMin:   10 + int(buf[3]%12),
		speechActivePct:     55 + int(buf[4]%22),
		speechFramesMin:     10 + int(buf[5]%6),
		speechFramesMax:     26 + int(buf[6]%14),
		pauseFramesMin:      5 + int(buf[7]%5),
		pauseFramesMax:      13 + int(buf[8]%8),
		syllableFramesMin:   2 + int(buf[9]%3),
		syllableFramesMax:   6 + int(buf[10]%4),
		activeDBovMin:       16 + int(buf[11]%6),
		activeDBovMax:       36 + int(buf[12]%6),
		noiseDBovMin:        51 + int(buf[13]%6),
		noiseDBovMax:        64 + int(buf[14]%8),
		vbrSpeechMin:        26 + int(buf[15]%6),
		vbrSpeechMax:        96 + int(buf[16]%16),
		vbrNoiseMin:         4 + int(buf[17]%3),
		vbrNoiseMax:         14 + int(buf[18]%5),
		videoKeepaliveMinMs: 230 + int(buf[19]%40),
		videoKeepaliveMaxMs: 340 + int(buf[20]%60),
		audioGapMinMs:       360 + int(buf[21]%40),
		audioGapMaxMs:       410 + int(buf[22]%50),
	}
}

func (p *callPersona) ensureInit() {
	if p.markerBaseUs != 0 {
		return
	}
	*p = deriveCallPersona(nil)
}

func (p *callPersona) markerDuration() time.Duration {
	p.ensureInit()
	us := p.markerBaseUs + randRange(-p.markerJitterUs, p.markerJitterUs)
	if us < 1500 {
		us = 1500
	}
	return time.Duration(us) * time.Microsecond
}

func (p *callPersona) initialRotationInterval() time.Duration {
	p.ensureInit()
	return time.Duration(p.rotationBaseMin+randRange(0, p.rotationJitterMin)) * time.Minute
}

func (p *callPersona) nextRotationInterval(jitterByte byte) time.Duration {
	p.ensureInit()
	j := int(jitterByte) % (p.rotationJitterMin + 1)
	return time.Duration(p.rotationBaseMin+j) * time.Minute
}

// rtpMediaState holds synchronized RTP/SRTP stream state (SSRCs, sequence numbers,
// frame-paced 90kHz VP8 timestamps, 48kHz Opus timestamps, per-SSRC RTCP counters,
// and Transport-CC receive samples) shared between ServerPacketConn sessions and ClientPacketConn.
