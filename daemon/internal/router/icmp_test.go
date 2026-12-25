package router

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
)

func TestBuildIPv4UDPReplyFragmentsMatrix(t *testing.T) {
	src := netip.MustParseAddrPort("1.1.1.1:53")
	dst := netip.MustParseAddrPort("10.0.0.2:41234")
	s4 := src.Addr().As4()
	d4 := dst.Addr().As4()

	payloadSizes := []int{1252, 1253, 1256, 1260, 1472, 4096}
	mtus := []int{1280, 1420, 1500}

	for _, mtu := range mtus {
		for _, size := range payloadSizes {
			t.Run(fmt.Sprintf("mtu=%d/payload=%d", mtu, size), func(t *testing.T) {
				payload := make([]byte, size)
				for i := range payload {
					payload[i] = byte((i*31 + 17) & 0xff)
				}

				frags := BuildIPv4UDPReplyFragments(src, dst, payload, mtu)
				if len(frags) == 0 {
					t.Fatalf("expected non-empty fragments")
				}

				totalUnfrag := 20 + 8 + size
				if totalUnfrag <= mtu {
					if len(frags) != 1 {
						t.Fatalf("expected 1 unfragmented packet, got %d", len(frags))
					}
					pkt := frags[0]
					if len(pkt) != totalUnfrag {
						t.Fatalf("expected len %d, got %d", totalUnfrag, len(pkt))
					}
					flagsFrag := binary.BigEndian.Uint16(pkt[6:8])
					if flagsFrag != 0 {
						t.Fatalf("expected DF=0, MF=0, FragOffset=0, got 0x%04x", flagsFrag)
					}
					if sum := internetChecksum(pkt[:20]); sum != 0 {
						t.Fatalf("invalid IPv4 header checksum: 0x%04x", sum)
					}
					want := BuildIPv4UDPReply(src, dst, payload)
					if !bytes.Equal(pkt, want) {
						t.Fatalf("fast path packet does not match BuildIPv4UDPReply")
					}
					return
				}

				// Fragmented path validation.
				if len(frags) < 2 {
					t.Fatalf("expected >= 2 fragments for totalLen=%d > mtu=%d, got %d", totalUnfrag, mtu, len(frags))
				}

				expectedMaxPayload := ((mtu - 20) / 8) * 8
				var sharedID uint16
				var reassembled []byte
				expectedOff := 0

				for i, frag := range frags {
					if len(frag) <= 20 {
						t.Fatalf("frag[%d]: too short (%d bytes)", i, len(frag))
					}
					if len(frag) > mtu {
						t.Fatalf("frag[%d]: exceeds mtu (%d > %d)", i, len(frag), mtu)
					}
					if frag[0] != 0x45 {
						t.Fatalf("frag[%d]: unexpected version/ihl 0x%02x", i, frag[0])
					}
					ipTotalLen := int(binary.BigEndian.Uint16(frag[2:4]))
					if ipTotalLen != len(frag) {
						t.Fatalf("frag[%d]: IP TotalLength=%d != len=%d", i, ipTotalLen, len(frag))
					}
					if frag[8] != 64 {
						t.Fatalf("frag[%d]: TTL=%d, want 64", i, frag[8])
					}
					if frag[9] != 17 {
						t.Fatalf("frag[%d]: Proto=%d, want 17", i, frag[9])
					}
					if !bytes.Equal(frag[12:16], s4[:]) || !bytes.Equal(frag[16:20], d4[:]) {
						t.Fatalf("frag[%d]: src/dst IP mismatch", i)
					}
					if sum := internetChecksum(frag[:20]); sum != 0 {
						t.Fatalf("frag[%d]: invalid IPv4 header checksum: 0x%04x", i, sum)
					}

					id := binary.BigEndian.Uint16(frag[4:6])
					if i == 0 {
						if id == 0 {
							t.Fatalf("frag[0]: IP ID must be non-zero")
						}
						sharedID = id
					} else if id != sharedID {
						t.Fatalf("frag[%d]: IP ID mismatch: got %d, want %d", i, id, sharedID)
					}

					flagsFrag := binary.BigEndian.Uint16(frag[6:8])
					if (flagsFrag & 0x4000) != 0 {
						t.Fatalf("frag[%d]: DF bit must be 0", i)
					}
					mf := (flagsFrag & 0x2000) != 0
					fragOff := int(flagsFrag&0x1fff) * 8
					if fragOff != expectedOff {
						t.Fatalf("frag[%d]: offset=%d, want %d", i, fragOff, expectedOff)
					}

					fragPayload := frag[20:]
					if i < len(frags)-1 {
						if !mf {
							t.Fatalf("frag[%d]: non-last fragment must have MF=1", i)
						}
						if len(fragPayload)%8 != 0 {
							t.Fatalf("frag[%d]: non-last fragment payload len %d not divisible by 8", i, len(fragPayload))
						}
						if len(fragPayload) != expectedMaxPayload {
							t.Fatalf("frag[%d]: payload len=%d, want %d", i, len(fragPayload), expectedMaxPayload)
						}
					} else {
						if mf {
							t.Fatalf("frag[%d]: last fragment must have MF=0", i)
						}
					}

					reassembled = append(reassembled, fragPayload...)
					expectedOff += len(fragPayload)
				}

				if len(reassembled) != 8+size {
					t.Fatalf("reassembled len=%d, want %d", len(reassembled), 8+size)
				}
				if got := binary.BigEndian.Uint16(reassembled[0:2]); got != src.Port() {
					t.Fatalf("UDP src port=%d, want %d", got, src.Port())
				}
				if got := binary.BigEndian.Uint16(reassembled[2:4]); got != dst.Port() {
					t.Fatalf("UDP dst port=%d, want %d", got, dst.Port())
				}
				if got := binary.BigEndian.Uint16(reassembled[4:6]); got != uint16(8+size) {
					t.Fatalf("UDP len=%d, want %d", got, 8+size)
				}
				if !bytes.Equal(reassembled[8:], payload) {
					t.Fatalf("reassembled UDP payload does not match original")
				}

				gotCSUM := binary.BigEndian.Uint16(reassembled[6:8])
				if gotCSUM == 0 {
					t.Fatalf("UDP checksum must be non-zero")
				}
				checkCopy := append([]byte(nil), reassembled...)
				checkCopy[6] = 0
				checkCopy[7] = 0
				wantCSUM := udpv4Checksum(s4[:], d4[:], checkCopy)
				if gotCSUM != wantCSUM {
					t.Fatalf("UDP checksum mismatch: got 0x%04x, want 0x%04x", gotCSUM, wantCSUM)
				}
			})
		}
	}
}

func TestBuildIPv4UDPReplyFragmentsEdgeCases(t *testing.T) {
	v4 := netip.MustParseAddrPort("1.1.1.1:53")
	v4Dst := netip.MustParseAddrPort("10.0.0.2:5353")
	v6 := netip.MustParseAddrPort("[2001:db8::1]:53")

	if got := BuildIPv4UDPReplyFragments(v6, v4Dst, []byte("hi"), 1280); got != nil {
		t.Fatalf("expected nil for IPv6 src, got %d frags", len(got))
	}
	if got := BuildIPv4UDPReplyFragments(v4, v6, []byte("hi"), 1280); got != nil {
		t.Fatalf("expected nil for IPv6 dst, got %d frags", len(got))
	}
	if got := BuildIPv4UDPReplyFragments(v6, v6, []byte("hi"), 1280); got != nil {
		t.Fatalf("expected nil for IPv6 src/dst, got %d frags", len(got))
	}

	// Oversized: 20 + 8 + 65508 = 65536 > 65535.
	oversized := make([]byte, 65508)
	if got := BuildIPv4UDPReplyFragments(v4, v4Dst, oversized, 1500); got != nil {
		t.Fatalf("expected nil for oversized datagram, got %d frags", len(got))
	}

	// Low MTU (< 576) clamps to 1280.
	p1252 := make([]byte, 1252)
	for _, lowMTU := range []int{0, 20, 28, 575} {
		frags := BuildIPv4UDPReplyFragments(v4, v4Dst, p1252, lowMTU)
		if len(frags) != 1 {
			t.Fatalf("mtu=%d: expected clamp to 1280 (1 frag for 1252B payload), got %d", lowMTU, len(frags))
		}
	}

	// Distinct calls allocate distinct non-zero IPv4 IDs.
	p1253 := make([]byte, 1253)
	f1 := BuildIPv4UDPReplyFragments(v4, v4Dst, p1253, 1280)
	f2 := BuildIPv4UDPReplyFragments(v4, v4Dst, p1253, 1280)
	id1 := binary.BigEndian.Uint16(f1[0][4:6])
	id2 := binary.BigEndian.Uint16(f2[0][4:6])
	if id1 == 0 || id2 == 0 || id1 == id2 {
		t.Fatalf("expected distinct non-zero IDs, got id1=%d id2=%d", id1, id2)
	}
}
