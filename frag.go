package webrtcobfs

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"sync"
	"time"
)

func randIntn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		var b [4]byte
		_, _ = rand.Read(b[:])
		return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
	}
	return int(v.Int64())
}

func randRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	return minVal + randIntn(maxVal-minVal+1)
}

func randBoolPct(pct int) bool {
	return randIntn(100) < pct
}

const (
	// vp8FragXByte marks a VP8 RTP packet carrying a fragmented tunneled datagram.
	// RFC 7741 Section 4.2: I=1 (PictureID present), K=1 (KeyIdx present).
	// Distinct from vp8DataXByte (0x80) and vp8KeepaliveXByte (0xA0), and carried
	// strictly inside the AES-128-GCM ciphertext.
	vp8FragXByte = 0x90

	// maxRTPFragPayload splits large QUIC datagrams (e.g. 1200-1350B QUIC Initial)
	// into equal VP8 slices whose wire UDP lengths stay below ~680B (under the 689B
	// DTLS ServerHello/Cert size verified to pass strict cellular paths).
	maxRTPFragPayload = 639
	minRTPFragPayload = 260
	maxRTPFragCount   = 15
	rtpFragHeaderLen  = 2 // [fragID, (fragIdx<<4)|fragTotal]

	rtpFragSlots         = 16
	rtpFragMaxPacketSize = 2048
	rtpFragTTL           = 2 * time.Second
)

// splitRTPPayload splits p into evenly sized slices no larger than maxFrag.
// Returns nil when no fragmentation is needed or when p exceeds maxFrag*maxRTPFragCount.
func splitRTPPayload(p []byte, maxFrag int) [][]byte {
	if maxFrag <= 0 || len(p) <= maxFrag {
		return nil
	}
	nFrags := (len(p) + maxFrag - 1) / maxFrag
	if nFrags < 2 || nFrags > maxRTPFragCount {
		return nil
	}
	minFrag := minRTPFragPayload
	if minFrag > maxFrag {
		minFrag = maxFrag
	}
	if nFrags+1 <= maxRTPFragCount && len(p) >= (nFrags+1)*minFrag && randBoolPct(35) {
		nFrags++
	}

	chunks := make([][]byte, 0, nFrags)
	remaining := len(p)
	off := 0
	for i := 0; i < nFrags; i++ {
		left := nFrags - i - 1
		if left == 0 {
			chunks = append(chunks, p[off:])
			break
		}
		lo := remaining - left*maxFrag
		if lo < minFrag && remaining-minFrag >= left {
			lo = minFrag
		}
		if lo < 1 {
			lo = 1
		}
		hi := remaining - left*minFrag
		if hi > maxFrag {
			hi = maxFrag
		}
		if hi < lo {
			hi = remaining - left
			if hi > maxFrag {
				hi = maxFrag
			}
		}
		sz := randRange(lo, hi)
		chunks = append(chunks, p[off:off+sz])
		off += sz
		remaining -= sz
	}
	return chunks
}

type rtpFragSlot struct {
	active     bool
	fragID     uint8
	total      uint8
	received   uint16
	lastSeenNs int64
	chunks     [maxRTPFragCount][]byte
}

func (s *rtpFragSlot) reset() {
	s.active = false
	s.fragID = 0
	s.total = 0
	s.received = 0
	s.lastSeenNs = 0
	for i := range s.chunks {
		s.chunks[i] = nil
	}
}

// rtpFragReassembler reassembles fragmented VP8 RTP payloads using a bounded
// fixed-size slot table with TTL eviction.
type rtpFragReassembler struct {
	mu    sync.Mutex
	slots [rtpFragSlots]rtpFragSlot
}

// push records one fragment and writes the complete reassembled datagram to dst
// once all fragments for fragID have arrived.
func (r *rtpFragReassembler) push(dst []byte, fragID, idx, total uint8, data []byte, nowNs int64) (int, bool) {
	if r == nil || total < 2 || total > maxRTPFragCount || idx >= total || len(data) == 0 {
		return 0, false
	}
	ttlNs := int64(rtpFragTTL)

	r.mu.Lock()
	defer r.mu.Unlock()

	matchIdx := -1
	freeIdx := -1
	oldestIdx := 0
	oldestNs := r.slots[0].lastSeenNs

	for i := range r.slots {
		s := &r.slots[i]
		if s.active && nowNs-s.lastSeenNs > ttlNs {
			s.reset()
		}
		if s.active && s.fragID == fragID && s.total == total {
			matchIdx = i
			break
		}
		if !s.active && freeIdx == -1 {
			freeIdx = i
		}
		if s.lastSeenNs < oldestNs {
			oldestNs = s.lastSeenNs
			oldestIdx = i
		}
	}

	if matchIdx == -1 {
		if freeIdx != -1 {
			matchIdx = freeIdx
		} else {
			matchIdx = oldestIdx
		}
		r.slots[matchIdx].reset()
		r.slots[matchIdx].active = true
		r.slots[matchIdx].fragID = fragID
		r.slots[matchIdx].total = total
	}

	s := &r.slots[matchIdx]
	s.lastSeenNs = nowNs
	bit := uint16(1) << idx
	if (s.received & bit) == 0 {
		cp := make([]byte, len(data))
		copy(cp, data)
		s.chunks[idx] = cp
		s.received |= bit
	}

	want := uint16(1)<<total - 1
	if s.received != want {
		return 0, false
	}

	totalLen := 0
	for i := uint8(0); i < total; i++ {
		totalLen += len(s.chunks[i])
	}
	if totalLen <= 0 || totalLen > len(dst) || totalLen > rtpFragMaxPacketSize {
		s.reset()
		return 0, false
	}

	off := 0
	for i := uint8(0); i < total; i++ {
		off += copy(dst[off:], s.chunks[i])
	}
	s.reset()
	return totalLen, true
}
