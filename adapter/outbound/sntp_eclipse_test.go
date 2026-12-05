package outbound

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/transport/titannative"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

type testMockCipher struct {
	lenAEAD  interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
		Overhead() int
	}
	bodyAEAD interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
		Overhead() int
	}
	counter uint64
}

func newMockPair(secret, salt []byte, label string) (*testMockCipher, *testMockCipher) {
	okm := make([]byte, 128)
	_, _ = io.ReadFull(hkdf.New(sha256.New, secret, salt, []byte("sntp-eclipse-v3-native-1/"+label)), okm)
	a0, _ := chacha20poly1305.NewX(okm[0:32])
	a1, _ := chacha20poly1305.NewX(okm[32:64])
	a2, _ := chacha20poly1305.NewX(okm[64:96])
	a3, _ := chacha20poly1305.NewX(okm[96:128])
	return &testMockCipher{lenAEAD: a0, bodyAEAD: a1}, &testMockCipher{lenAEAD: a2, bodyAEAD: a3}
}

func (c *testMockCipher) readFrame(r io.Reader, aad []byte) ([]byte, error) {
	var hdr [18]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	var nonce [24]byte
	binary.BigEndian.PutUint64(nonce[16:], c.counter)
	lb, err := c.lenAEAD.Open(nil, nonce[:], hdr[:], aad)
	if err != nil {
		return nil, err
	}
	ct2 := make([]byte, binary.BigEndian.Uint16(lb))
	if _, err := io.ReadFull(r, ct2); err != nil {
		return nil, err
	}
	baad := append(append([]byte(nil), aad...), hdr[:]...)
	inner, err := c.bodyAEAD.Open(nil, nonce[:], ct2, baad)
	if err != nil {
		return nil, err
	}
	c.counter++
	plen := int(binary.BigEndian.Uint16(inner[:2]))
	return inner[2 : 2+plen], nil
}

func (c *testMockCipher) writeFrame(w io.Writer, plain, aad []byte) error {
	inner := make([]byte, 2+len(plain))
	binary.BigEndian.PutUint16(inner[:2], uint16(len(plain)))
	copy(inner[2:], plain)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(inner)+c.bodyAEAD.Overhead()))
	var nonce [24]byte
	binary.BigEndian.PutUint64(nonce[16:], c.counter)
	ct1 := c.lenAEAD.Seal(nil, nonce[:], lb[:], aad)
	baad := append(append([]byte(nil), aad...), ct1...)
	out := c.bodyAEAD.Seal(ct1, nonce[:], inner, baad)
	c.counter++
	return titannative.WriteAll(w, out)
}

func startMockSntpEclipseServer(t *testing.T, srvPriv *ecdh.PrivateKey, handler func(cmd byte, uuid, host string, port uint16, tx, rx *testMockCipher, conn net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var prefix [48]byte
				if _, err := io.ReadFull(c, prefix[:]); err != nil {
					return
				}
				cliPub, err := ecdh.X25519().NewPublicKey(prefix[:32])
				if err != nil {
					return
				}
				shared1, err := srvPriv.ECDH(cliPub)
				if err != nil {
					return
				}
				rxHS, txHS := newMockPair(shared1, prefix[32:48], "handshake")
				var wireBuf bytes.Buffer
				wireBuf.Write(prefix[:])
				helloBuf, err := rxHS.readFrame(io.TeeReader(c, &wireBuf), prefix[:])
				if err != nil {
					return
				}
				transcript := sha256.Sum256(wireBuf.Bytes())

				plen := int(binary.BigEndian.Uint16(helloBuf[:2]))
				p := helloBuf[2 : 2+plen]
				cmd := p[1]
				ulen := int(p[26])
				uuid := string(p[27 : 27+ulen])
				off := 27 + ulen
				hlen := int(binary.BigEndian.Uint16(p[off : off+2]))
				host := string(p[off+2 : off+2+hlen])
				port := binary.BigEndian.Uint16(p[off+2+hlen : off+4+hlen])

				srvEph, _ := ecdh.X25519().GenerateKey(rand.Reader)
				srvEphBytes := srvEph.PublicKey().Bytes()
				shello := make([]byte, 34)
				shello[0] = 0x03
				shello[1] = 0x01
				copy(shello[2:], srvEphBytes)
				if err := txHS.writeFrame(c, shello, transcript[:]); err != nil {
					return
				}

				shared2, _ := srvEph.ECDH(cliPub)
				secret := append(append([]byte(nil), shared1...), shared2...)
				h := sha256.New()
				_, _ = h.Write(transcript[:])
				_, _ = h.Write(srvEphBytes)
				rxT, txT := newMockPair(secret, h.Sum(nil), "traffic")
				handler(cmd, uuid, host, port, txT, rxT, c)
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), tcpAddr.Port
}

func TestSntpEclipseTCPAndUDP(t *testing.T) {
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(srvPriv.PublicKey().Bytes())

	const testUUID = "tk1.10001.1893456000.0123456789abcdef0123456789abcdef"

	host, port := startMockSntpEclipseServer(t, srvPriv, func(cmd byte, uuid, targetHost string, targetPort uint16, tx, rx *testMockCipher, conn net.Conn) {
		if uuid != testUUID {
			return
		}
		if cmd == sntpEclipseCmdTCP {
			if targetHost != "example.com" || targetPort != 443 {
				return
			}
			for {
				msg, err := rx.readFrame(conn, nil)
				if err != nil {
					return
				}
				if err := tx.writeFrame(conn, msg, nil); err != nil {
					return
				}
			}
		}
		if cmd == sntpEclipseCmdUDP {
			frame, err := rx.readFrame(conn, nil)
			if err != nil {
				return
			}
			tlen := int(binary.BigEndian.Uint16(frame[:2]))
			addrStr := string(frame[2 : 2+tlen])
			payload := frame[2+tlen:]
			resp := make([]byte, 2+len(addrStr)+len(payload))
			binary.BigEndian.PutUint16(resp[:2], uint16(len(addrStr)))
			copy(resp[2:], addrStr)
			copy(resp[2+len(addrStr):], payload)
			_ = tx.writeFrame(conn, resp, nil)
		}
	})

	proxy, err := NewSntpEclipse(SntpEclipseOption{
		Name:            "test-sntp",
		Server:          host,
		Port:            port,
		UUID:            testUUID,
		ServerPublicKey: pubB64,
		Mode:            "sntp-eclipse-v3-native-1",
		UDP:             true,
	})
	if err != nil {
		t.Fatalf("NewSntpEclipse: %v", err)
	}
	if proxy.Type() != C.SntpEclipse || proxy.Type().String() != "SntpEclipse" {
		t.Fatalf("unexpected type: %v", proxy.Type())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// TCP multi-frame test (exceeds single MaxPayload chunk)
	conn, err := proxy.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 443})
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	big := bytes.Repeat([]byte("hello-sntp-eclipse!"), 2000) // 38000 bytes -> 3 frames
	if _, err := conn.Write(big); err != nil {
		t.Fatalf("TCP write: %v", err)
	}
	got := make([]byte, len(big))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("TCP read: %v", err)
	}
	if !bytes.Equal(got, big) {
		t.Fatal("TCP echoed bytes mismatch")
	}
	_ = conn.Close()

	// UDP packet roundtrip test
	pc, err := proxy.ListenPacketContext(ctx, &C.Metadata{
		DstIP:   netip.MustParseAddr("192.0.2.53"),
		DstPort: 53,
	})
	if err != nil {
		t.Fatalf("ListenPacketContext: %v", err)
	}
	defer pc.Close()

	dstAddr := &net.UDPAddr{IP: net.ParseIP("192.0.2.53"), Port: 53}
	wantUDP := []byte("dns-query-payload")
	if _, err := pc.WriteTo(wantUDP, dstAddr); err != nil {
		t.Fatalf("UDP WriteTo: %v", err)
	}
	rbuf := make([]byte, 128)
	n, fromAddr, err := pc.ReadFrom(rbuf)
	if err != nil {
		t.Fatalf("UDP ReadFrom: %v", err)
	}
	if fromAddr.String() != "192.0.2.53:53" || !bytes.Equal(rbuf[:n], wantUDP) {
		t.Fatalf("UDP mismatch: from=%v data=%q", fromAddr, rbuf[:n])
	}
}
