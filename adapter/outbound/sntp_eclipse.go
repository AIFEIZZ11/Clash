package outbound

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	N "github.com/ProjectClash/Clash/common/net"
	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/transport/titannative"
)

const (
	sntpEclipseModeV3Native1 = "sntp-eclipse-v3-native-1"

	sntpEclipseCmdTCP byte = 0x01
	sntpEclipseCmdUDP byte = 0x02

	sntpEclipseMaxMeta    = 0xff
	sntpEclipseMaxHost    = 0x400
	sntpEclipseMaxMetaCmd = 0x44c
	sntpEclipseMinHello   = 0x1f0
)

type SntpEclipseOption struct {
	BasicOption
	Name            string `proxy:"name"`
	Server          string `proxy:"server"`
	Port            int    `proxy:"port"`
	UUID            string `proxy:"uuid"`
	ServerPublicKey string `proxy:"server-public-key"`
	Mode            string `proxy:"mode,omitempty"`
	UDP             bool   `proxy:"udp,omitempty"`
}

type SntpEclipse struct {
	*Base
	dialer C.Dialer
	option *SntpEclipseOption
	mode   string
	uuid   string
	srvPub *ecdh.PublicKey
}

func normalizeSntpEclipseMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", sntpEclipseModeV3Native1:
		return sntpEclipseModeV3Native1, nil
	default:
		return "", fmt.Errorf("unsupported sntp-eclipse mode: %s", mode)
	}
}

func decodeSntpEclipseURLBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty base64")
	}
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func NewSntpEclipse(option SntpEclipseOption) (*SntpEclipse, error) {
	if strings.TrimSpace(option.Server) == "" || option.Port <= 0 || option.Port > 0xffff {
		return nil, fmt.Errorf("sntp-eclipse %s requires a valid server and port", option.Name)
	}

	uuid := strings.TrimSpace(option.UUID)
	if uuid == "" {
		return nil, errors.New("sntp-eclipse uuid is required")
	}
	if len(uuid) > sntpEclipseMaxMeta {
		return nil, errors.New("sntp-eclipse uuid too long")
	}

	mode, err := normalizeSntpEclipseMode(option.Mode)
	if err != nil {
		return nil, err
	}

	rawKey, err := decodeSntpEclipseURLBase64(option.ServerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("decode server public key: %w", err)
	}
	srvPub, err := ecdh.X25519().NewPublicKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("parse server public key: %w", err)
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	s := &SntpEclipse{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.SntpEclipse,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
		mode:   mode,
		uuid:   uuid,
		srvPub: srvPub,
	}
	s.dialer = option.NewDialer(s.DialOptions())
	return s, nil
}

func encodeSntpEclipseHello(cmd byte, uuid string, host string, port uint16) ([]byte, error) {
	if cmd != sntpEclipseCmdTCP && cmd != sntpEclipseCmdUDP {
		return nil, errors.New("invalid native command")
	}
	if len(uuid) > sntpEclipseMaxMeta || len(host) > sntpEclipseMaxHost || len(uuid)+len(host) > sntpEclipseMaxMetaCmd {
		return nil, errors.New("native hello metadata too long")
	}

	var helloRand [16]byte
	if _, err := io.ReadFull(rand.Reader, helloRand[:]); err != nil {
		return nil, err
	}

	payload := make([]byte, 0, 2+8+16+1+len(uuid)+2+len(host)+2)
	payload = append(payload, 0x03, cmd)
	payload = binary.BigEndian.AppendUint64(payload, uint64(time.Now().Unix()))
	payload = append(payload, helloRand[:]...)
	payload = append(payload, byte(len(uuid)))
	payload = append(payload, uuid...)
	payload = binary.BigEndian.AppendUint16(payload, uint16(len(host)))
	payload = append(payload, host...)
	payload = binary.BigEndian.AppendUint16(payload, port)

	baseLen := len(uuid) + len(host) + 0x21
	if baseLen < sntpEclipseMinHello {
		baseLen = sntpEclipseMinHello
	}
	padMax := titannative.MaxHelloPayload - baseLen
	if padMax > titannative.MaxPadding {
		padMax = titannative.MaxPadding
	}
	if padMax < 0 {
		padMax = 0
	}
	extra, err := titannative.RandomPadding(padMax)
	if err != nil {
		return nil, err
	}

	targetLen := baseLen + extra
	if minLen := len(payload) + 2; targetLen < minLen {
		targetLen = minLen
	}
	if targetLen > titannative.MaxHelloPayload {
		targetLen = titannative.MaxHelloPayload
	}

	buf := make([]byte, targetLen)
	binary.BigEndian.PutUint16(buf[:2], uint16(len(payload)))
	copy(buf[2:], payload)
	if tail := buf[2+len(payload):]; len(tail) > 0 {
		if _, err := io.ReadFull(rand.Reader, tail); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func targetHostFromMetadata(metadata *C.Metadata) string {
	if metadata.Host != "" {
		return metadata.Host
	}
	if metadata.DstIP.IsValid() {
		return metadata.DstIP.String()
	}
	return ""
}

func (s *SntpEclipse) dialEclipse(ctx context.Context, cmd byte, host string, port uint16) (_ *sntpEclipseConn, err error) {
	helloBuf, err := encodeSntpEclipseHello(cmd, s.uuid, host, port)
	if err != nil {
		return nil, err
	}

	c, err := s.dialer.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", s.addr, err)
	}
	defer func(conn net.Conn) {
		safeConnClose(conn, err)
	}(c)

	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = c.SetDeadline(time.Now())
	})
	tx, rx, err := titannative.Connect(c, s.srvPub, helloBuf)
	stopped := stopCancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%s handshake error: %w", s.addr, err)
	}
	if !stopped {
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
			return nil, err
		}
	}
	_ = c.SetDeadline(time.Time{})

	return &sntpEclipseConn{
		Conn: c,
		tx:   tx,
		rx:   rx,
	}, nil
}

func (s *SntpEclipse) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	eConn, err := s.dialEclipse(ctx, sntpEclipseCmdTCP, targetHostFromMetadata(metadata), metadata.DstPort)
	if err != nil {
		return nil, err
	}
	return NewConn(eConn, s), nil
}

func (s *SntpEclipse) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if !s.udp {
		return nil, C.ErrNotSupport
	}
	if err := s.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	eConn, err := s.dialEclipse(ctx, sntpEclipseCmdUDP, targetHostFromMetadata(metadata), metadata.DstPort)
	if err != nil {
		return nil, err
	}
	return NewPacketConn(N.NewThreadSafePacketConn(&sntpEclipsePacketConn{conn: eConn}), s), nil
}

func (s *SntpEclipse) SupportUOT() bool {
	return s.udp
}

func (s *SntpEclipse) ProxyInfo() C.ProxyInfo {
	info := s.Base.ProxyInfo()
	info.DialerProxy = s.option.DialerProxy
	return info
}

type sntpEclipseConn struct {
	net.Conn
	tx      *titannative.Cipher
	rx      *titannative.Cipher
	readMu  sync.Mutex
	writeMu sync.Mutex
	readBuf []byte
}

func (c *sntpEclipseConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readBuf) == 0 {
		frame, err := c.rx.Read(c.Conn, nil, titannative.MaxPayload)
		if err != nil {
			return 0, err
		}
		c.readBuf = frame
	}

	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	if len(c.readBuf) == 0 {
		c.readBuf = nil
	}
	return n, nil
}

func (c *sntpEclipseConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > titannative.MaxPayload {
			n = titannative.MaxPayload
		}
		if err := c.tx.Write(c.Conn, p[:n], nil); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *sntpEclipseConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type sntpEclipsePacketConn struct {
	conn *sntpEclipseConn
}

func (c *sntpEclipsePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.conn.readMu.Lock()
	defer c.conn.readMu.Unlock()

	frame, err := c.conn.rx.Read(c.conn.Conn, nil, titannative.MaxPayload)
	if err != nil {
		return 0, nil, err
	}
	if len(frame) < 2 {
		return 0, nil, errors.New("short packet")
	}
	targetLen := int(binary.BigEndian.Uint16(frame[:2]))
	if targetLen <= 0 || len(frame) < 2+targetLen {
		return 0, nil, errors.New("invalid target length")
	}
	target := string(frame[2 : 2+targetLen])
	addr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return 0, nil, err
	}
	n := copy(p, frame[2+targetLen:])
	return n, addr, nil
}

func (c *sntpEclipsePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("missing udp target")
	}
	c.conn.writeMu.Lock()
	defer c.conn.writeMu.Unlock()

	target := addr.String()
	totalLen := 2 + len(target) + len(p)
	if totalLen > titannative.MaxPayload {
		return 0, titannative.ErrPayloadTooLarge
	}

	buf := make([]byte, totalLen)
	binary.BigEndian.PutUint16(buf[:2], uint16(len(target)))
	copy(buf[2:], target)
	copy(buf[2+len(target):], p)

	if err := c.conn.tx.Write(c.conn.Conn, buf, nil); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *sntpEclipsePacketConn) Close() error {
	return c.conn.Close()
}

func (c *sntpEclipsePacketConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *sntpEclipsePacketConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *sntpEclipsePacketConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *sntpEclipsePacketConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}
