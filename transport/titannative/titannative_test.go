package titannative

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func acceptMockServer(t *testing.T, conn net.Conn, srvPriv *ecdh.PrivateKey) ([]byte, *Cipher, *Cipher) {
	t.Helper()
	var prefix [48]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		t.Fatalf("server read prefix: %v", err)
	}
	cliPub, err := ecdh.X25519().NewPublicKey(prefix[:32])
	if err != nil {
		t.Fatalf("server parse client pub: %v", err)
	}
	shared1, err := srvPriv.ECDH(cliPub)
	if err != nil {
		t.Fatalf("server ecdh1: %v", err)
	}
	// Note: client tx == server rx (k0/k1), client rx == server tx (k2/k3)
	rxHS, txHS, err := derive(shared1, prefix[32:48], "handshake")
	if err != nil {
		t.Fatalf("server derive hs: %v", err)
	}

	var wireBuf bytes.Buffer
	wireBuf.Write(prefix[:])
	tee := io.TeeReader(conn, &wireBuf)

	helloPayload, err := rxHS.Read(tee, prefix[:], MaxHelloPayload)
	if err != nil {
		t.Fatalf("server read hello: %v", err)
	}
	transcriptHash := sha256.Sum256(wireBuf.Bytes())

	srvEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("server gen eph: %v", err)
	}
	srvEphBytes := srvEph.PublicKey().Bytes()

	shello := make([]byte, serverHelloLen)
	shello[0] = 0x03
	shello[1] = 0x01
	copy(shello[2:], srvEphBytes)

	if err := txHS.Write(conn, shello, transcriptHash[:]); err != nil {
		t.Fatalf("server write shello: %v", err)
	}

	shared2, err := srvEph.ECDH(cliPub)
	if err != nil {
		t.Fatalf("server ecdh2: %v", err)
	}
	rxTraffic, txTraffic, err := traffic(shared1, shared2, transcriptHash[:], srvEphBytes)
	if err != nil {
		t.Fatalf("server derive traffic: %v", err)
	}
	return helloPayload, txTraffic, rxTraffic
}

func TestConnectAndBidirectionalTraffic(t *testing.T) {
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen server key: %v", err)
	}

	cliConn, srvConn := net.Pipe()
	defer cliConn.Close()
	defer srvConn.Close()

	wantHello := make([]byte, 520)
	binary.BigEndian.PutUint16(wantHello[:2], 16)
	copy(wantHello[2:], []byte("test-hello-frame"))

	srvErrCh := make(chan error, 1)
	go func() {
		gotHello, srvTx, srvRx := acceptMockServer(t, srvConn, srvPriv)
		if !bytes.Equal(gotHello, wantHello) {
			t.Errorf("hello mismatch: got %d bytes", len(gotHello))
		}
		for i := 0; i < 4; i++ {
			msg, err := srvRx.Read(srvConn, nil, MaxPayload)
			if err != nil {
				srvErrCh <- err
				return
			}
			if err := srvTx.Write(srvConn, append([]byte("echo:"), msg...), nil); err != nil {
				srvErrCh <- err
				return
			}
		}
		srvErrCh <- nil
	}()

	cliTx, cliRx, err := Connect(cliConn, srvPriv.PublicKey(), wantHello)
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	for i, payload := range [][]byte{
		[]byte("hello-0"),
		bytes.Repeat([]byte("A"), 4096),
		bytes.Repeat([]byte("B"), MaxPayload-5),
		[]byte{},
	} {
		if err := cliTx.Write(cliConn, payload, nil); err != nil {
			t.Fatalf("client write #%d: %v", i, err)
		}
		got, err := cliRx.Read(cliConn, nil, MaxPayload)
		if err != nil {
			t.Fatalf("client read #%d: %v", i, err)
		}
		want := append([]byte("echo:"), payload...)
		if !bytes.Equal(got, want) {
			t.Fatalf("roundtrip #%d mismatch: got %d bytes, want %d bytes", i, len(got), len(want))
		}
	}

	if err := <-srvErrCh; err != nil {
		t.Fatalf("server goroutine error: %v", err)
	}
}

func TestCipherRejectsTamperedAAD(t *testing.T) {
	tx, rx, err := derive(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16), "handshake")
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	var buf bytes.Buffer
	if err := tx.Write(&buf, []byte("secret"), []byte("aad-good")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Using wrong cipher (rx has k2/k3) or wrong AAD must fail; use same key pair with wrong AAD:
	sameRx, _, _ := derive(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16), "handshake")
	if _, err := sameRx.Read(bytes.NewReader(buf.Bytes()), []byte("aad-bad"), MaxPayload); err == nil {
		t.Fatal("expected AAD mismatch to fail")
	}
	if _, err := rx.Read(bytes.NewReader(buf.Bytes()), []byte("aad-good"), MaxPayload); err == nil {
		t.Fatal("expected mismatched direction keys to fail")
	}
}
