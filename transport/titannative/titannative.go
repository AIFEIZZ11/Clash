package titannative

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/big"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	labelPrefix = "sntp-eclipse-v3-native-1/"

	MaxPayload          = 0x3ffe
	MaxPadding          = 0xff
	MaxHelloPayload     = 0x4f0
	MaxHandshakeRetries = 16

	headerOverhead = 2 + chacha20poly1305.Overhead // 18 bytes
	minBodyCipher  = 2 + chacha20poly1305.Overhead // 18 bytes
	maxBodyCipher  = 0x4010
	serverHelloLen = 2 + 32 // ver(1) + status(1) + serverEphPub(32)
)

var (
	ErrCipherBroken    = errors.New("titannative: cipher state broken")
	ErrPayloadTooLarge = errors.New("titannative: payload too large")
	ErrInvalidPadding  = errors.New("titannative: invalid padding bound")
	ErrInvalidFrame    = errors.New("titannative: invalid frame")
	ErrHandshakeRetry  = errors.New("titannative: handshake retry limit reached")
	ErrInvalidResponse = errors.New("titannative: invalid server hello")
)

// Cipher implements the dual-AEAD length-and-body framed stream cipher used by
// sntp-eclipse-v3-native-1.
type Cipher struct {
	mu       sync.Mutex
	lenAEAD  cipher.AEAD
	bodyAEAD cipher.AEAD
	counter  uint64
	broken   bool
}

// RandomPadding returns a cryptographically random integer in [0, max].
func RandomPadding(max int) (int, error) {
	if max < 0 {
		return 0, ErrInvalidPadding
	}
	if max == 0 {
		return 0, nil
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(max)+1))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

// WriteAll writes all bytes of p to w.
func WriteAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func derive(secret, salt []byte, label string) (*Cipher, *Cipher, error) {
	info := make([]byte, len(labelPrefix)+len(label))
	copy(info, labelPrefix)
	copy(info[len(labelPrefix):], label)

	okm := make([]byte, 128)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, salt, info), okm); err != nil {
		return nil, nil, err
	}

	var aeads [4]cipher.AEAD
	for i := 0; i < 4; i++ {
		a, err := chacha20poly1305.NewX(okm[i*32 : (i+1)*32])
		if err != nil {
			return nil, nil, err
		}
		aeads[i] = a
	}

	tx := &Cipher{lenAEAD: aeads[0], bodyAEAD: aeads[1]}
	rx := &Cipher{lenAEAD: aeads[2], bodyAEAD: aeads[3]}
	return tx, rx, nil
}

func traffic(shared1, shared2, transcriptHash, serverEphPub []byte) (*Cipher, *Cipher, error) {
	secret := make([]byte, len(shared1)+len(shared2))
	copy(secret, shared1)
	copy(secret[len(shared1):], shared2)

	h := sha256.New()
	_, _ = h.Write(transcriptHash)
	_, _ = h.Write(serverEphPub)
	salt := h.Sum(nil)

	return derive(secret, salt, "traffic")
}

func (c *Cipher) seal(plain, aad []byte) ([]byte, error) {
	if c.broken || c.counter == math.MaxUint64 || len(plain) > MaxPayload {
		c.broken = true
		if len(plain) > MaxPayload {
			return nil, ErrPayloadTooLarge
		}
		return nil, ErrCipherBroken
	}

	maxPad := MaxPayload - len(plain)
	if maxPad > MaxPadding {
		maxPad = MaxPadding
	}
	padLen, err := RandomPadding(maxPad)
	if err != nil {
		c.broken = true
		return nil, err
	}

	inner := make([]byte, 2+len(plain)+padLen)
	binary.BigEndian.PutUint16(inner[:2], uint16(len(plain)))
	copy(inner[2:], plain)
	if padLen > 0 {
		if _, err := io.ReadFull(rand.Reader, inner[2+len(plain):]); err != nil {
			c.broken = true
			return nil, err
		}
	}

	var lenPlain [2]byte
	binary.BigEndian.PutUint16(lenPlain[:], uint16(len(inner)+c.bodyAEAD.Overhead()))

	var nonce [chacha20poly1305.NonceSizeX]byte
	binary.BigEndian.PutUint64(nonce[16:], c.counter)

	ct1 := c.lenAEAD.Seal(nil, nonce[:], lenPlain[:], aad)

	bodyAAD := make([]byte, len(aad)+len(ct1))
	copy(bodyAAD, aad)
	copy(bodyAAD[len(aad):], ct1)

	out := c.bodyAEAD.Seal(ct1, nonce[:], inner, bodyAAD)
	c.counter++
	return out, nil
}

// Write seals plain with optional aad and writes the full frame to w.
func (c *Cipher) Write(w io.Writer, plain, aad []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	frame, err := c.seal(plain, aad)
	if err != nil {
		c.broken = true
		return err
	}
	if err := WriteAll(w, frame); err != nil {
		c.broken = true
		return err
	}
	return nil
}

// Read reads and decrypts a single frame from r with optional aad and maximum plaintext length.
func (c *Cipher) Read(r io.Reader, aad []byte, maxPlain int) (plain []byte, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer func() {
		if err != nil {
			c.broken = true
		}
	}()

	if c.broken || c.counter == math.MaxUint64 || maxPlain < 0 || maxPlain > MaxPayload {
		return nil, ErrCipherBroken
	}

	var hdr [headerOverhead]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}

	var nonce [chacha20poly1305.NonceSizeX]byte
	binary.BigEndian.PutUint64(nonce[16:], c.counter)

	lenPlain, err := c.lenAEAD.Open(nil, nonce[:], hdr[:], aad)
	if err != nil {
		return nil, err
	}
	if len(lenPlain) != 2 {
		return nil, ErrInvalidFrame
	}

	ct2Len := int(binary.BigEndian.Uint16(lenPlain))
	maxCT2 := maxPlain + 2 + MaxPadding + c.bodyAEAD.Overhead()
	if maxCT2 > maxBodyCipher {
		maxCT2 = maxBodyCipher
	}
	if ct2Len < minBodyCipher || ct2Len > maxCT2 {
		return nil, ErrInvalidFrame
	}

	body := make([]byte, ct2Len)
	if _, err = io.ReadFull(r, body); err != nil {
		return nil, err
	}

	bodyAAD := make([]byte, len(aad)+len(hdr))
	copy(bodyAAD, aad)
	copy(bodyAAD[len(aad):], hdr[:])

	inner, err := c.bodyAEAD.Open(nil, nonce[:], body, bodyAAD)
	if err != nil {
		return nil, err
	}
	if len(inner) < 2 {
		return nil, ErrInvalidFrame
	}

	plainLen := int(binary.BigEndian.Uint16(inner[:2]))
	if plainLen > maxPlain || plainLen > len(inner)-2 || len(inner)-2-plainLen > MaxPadding {
		return nil, ErrInvalidFrame
	}

	c.counter++
	return inner[2 : 2+plainLen], nil
}

func isReservedPrefix(sealed []byte) bool {
	if len(sealed) < 2 {
		return false
	}
	switch binary.BigEndian.Uint16(sealed[:2]) {
	case 0x0200, 0x0300, 0x0400, 0x0500:
		return true
	default:
		return false
	}
}

// Connect performs the sntp-eclipse-v3-native-1 client handshake over rw and
// returns the derived traffic ciphers for write (tx) and read (rx).
func Connect(rw io.ReadWriter, serverPub *ecdh.PublicKey, helloPayload []byte) (*Cipher, *Cipher, error) {
	if len(helloPayload) > MaxHelloPayload {
		return nil, nil, ErrPayloadTooLarge
	}
	if serverPub == nil {
		return nil, nil, errors.New("titannative: server public key is required")
	}

	curve := ecdh.X25519()
	ephPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	shared1, err := ephPriv.ECDH(serverPub)
	if err != nil {
		return nil, nil, err
	}
	ephPubBytes := ephPriv.PublicKey().Bytes()

	var (
		wire []byte
		rxHS *Cipher
	)
	for attempt := 0; attempt < MaxHandshakeRetries; attempt++ {
		prefix := make([]byte, 48)
		copy(prefix[:32], ephPubBytes)
		if _, err := io.ReadFull(rand.Reader, prefix[32:48]); err != nil {
			return nil, nil, err
		}
		txHS, rx, err := derive(shared1, prefix[32:48], "handshake")
		if err != nil {
			return nil, nil, err
		}
		sealed, err := txHS.seal(helloPayload, prefix)
		if err != nil {
			return nil, nil, err
		}
		if isReservedPrefix(sealed) {
			continue
		}
		wire = make([]byte, 48+len(sealed))
		copy(wire[:48], prefix)
		copy(wire[48:], sealed)
		rxHS = rx
		break
	}
	if wire == nil {
		return nil, nil, ErrHandshakeRetry
	}

	transcriptHash := sha256.Sum256(wire)
	if err := WriteAll(rw, wire); err != nil {
		return nil, nil, err
	}

	resp, err := rxHS.Read(rw, transcriptHash[:], serverHelloLen)
	if err != nil {
		return nil, nil, err
	}
	if len(resp) != serverHelloLen || resp[0] != 0x03 || resp[1] != 0x01 {
		return nil, nil, ErrInvalidResponse
	}

	serverEphBytes := resp[2:34]
	serverEphPub, err := curve.NewPublicKey(serverEphBytes)
	if err != nil {
		return nil, nil, ErrInvalidResponse
	}
	shared2, err := ephPriv.ECDH(serverEphPub)
	if err != nil {
		return nil, nil, err
	}

	return traffic(shared1, shared2, transcriptHash[:], serverEphBytes)
}
