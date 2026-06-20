package quic

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/qerr"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/stretchr/testify/require"
)

func newQMuxConnPair(t *testing.T, conf *Config) (*Conn, *Conn) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	serverTLS, clientTLS := newQMuxTLSConfigs(t, "qmux-test")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	serverCh := make(chan struct {
		conn *Conn
		err  error
	}, 1)
	go func() {
		conn, err := AcceptQMux(ctx, serverConn, serverTLS, conf)
		serverCh <- struct {
			conn *Conn
			err  error
		}{conn: conn, err: err}
	}()
	client, err := DialQMux(ctx, clientConn, clientTLS, conf)
	require.NoError(t, err)
	res := <-serverCh
	require.NoError(t, res.err)
	t.Cleanup(func() {
		client.CloseWithError(0, "")
		res.conn.CloseWithError(0, "")
	})
	return client, res.conn
}

func TestQMuxStreamRoundTrip(t *testing.T) {
	client, server := newQMuxConnPair(t, nil)

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		str, err := server.AcceptStream(context.Background())
		require.NoError(t, err)
		data, err := io.ReadAll(str)
		require.NoError(t, err)
		require.Equal(t, []byte("hello over qmux"), data)
		_, err = str.Write([]byte("response over qmux"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
	}()

	str, err := client.OpenStreamSync(context.Background())
	require.NoError(t, err)
	_, err = str.Write([]byte("hello over qmux"))
	require.NoError(t, err)
	require.NoError(t, str.Close())
	data, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, []byte("response over qmux"), data)
	<-serverDone
}

func TestQMuxDatagramRoundTrip(t *testing.T) {
	client, server := newQMuxConnPair(t, &Config{EnableDatagrams: true})

	require.NoError(t, client.SendDatagram([]byte("datagram over qmux")))
	data, err := server.ReceiveDatagram(context.Background())
	require.NoError(t, err)
	require.Equal(t, []byte("datagram over qmux"), data)
}

func TestQMuxRejectsPostSetupTransportParameters(t *testing.T) {
	client, server := newQMuxConnPair(t, nil)

	client.queueControlFrame(&wire.QXTransportParametersFrame{
		TransportParameters: newQMuxTransportParameters(client.config).MarshalQMux(),
	})

	select {
	case <-server.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for QMux server to close")
	}
	var transportErr *qerr.TransportError
	require.True(t, errors.As(context.Cause(server.Context()), &transportErr))
	require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
}

func TestQMuxRejectsNonContiguousStreamFrame(t *testing.T) {
	client, server := newQMuxConnPair(t, nil)

	client.queueControlFrame(&wire.StreamFrame{
		StreamID:       protocol.StreamID(0),
		Offset:         1,
		Data:           []byte("out of order"),
		DataLenPresent: true,
	})

	select {
	case <-server.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for QMux server to close")
	}
	var transportErr *qerr.TransportError
	require.True(t, errors.As(context.Cause(server.Context()), &transportErr))
	require.Equal(t, qerr.ProtocolViolation, transportErr.ErrorCode)
	require.Contains(t, transportErr.ErrorMessage, "non-contiguous QMux STREAM frame")
}

func TestQMuxExchangeRejectsNonTPFirstFrame(t *testing.T) {
	c1, c2 := net.Pipe()
	t.Cleanup(func() { c1.Close(); c2.Close() })
	local := newQMuxTransportParameters(populateConfig(nil))

	closeFrameCh := make(chan *wire.ConnectionCloseFrame, 1)
	go func() {
		// Read (and discard) the local QX_TRANSPORT_PARAMETERS record.
		_, _ = readQMuxRecord(c2, wire.DefaultMaxRecordSize, make([]byte, 0, int(wire.DefaultMaxRecordSize)))
		// Send a first record whose first frame is a STREAM frame, not QX_TRANSPORT_PARAMETERS.
		payload, _ := (&wire.StreamFrame{StreamID: 0, Data: []byte("x"), DataLenPresent: true}).Append(nil, protocol.Version1)
		record, _ := appendQMuxRecord(nil, payload, wire.DefaultMaxRecordSize)
		_, _ = c2.Write(record)
		// The peer must respond with a CONNECTION_CLOSE frame.
		ccRecord, err := readQMuxRecord(c2, wire.DefaultMaxRecordSize, make([]byte, 0, int(wire.DefaultMaxRecordSize)))
		if err != nil {
			closeFrameCh <- nil
			return
		}
		parser := wire.NewFrameParser(false, false, false)
		parser.SetSupportsQMux(true)
		ft, l, err := parser.ParseType(ccRecord, protocol.Encryption1RTT)
		if err != nil {
			closeFrameCh <- nil
			return
		}
		frame, _, err := parser.ParseLessCommonFrame(ft, ccRecord[l:], protocol.Version1)
		if err != nil {
			closeFrameCh <- nil
			return
		}
		ccf, _ := frame.(*wire.ConnectionCloseFrame)
		closeFrameCh <- ccf
	}()

	_, _, err := exchangeQMuxTransportParameters(c1, local)
	require.Error(t, err)
	var transportErr *qerr.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)

	select {
	case ccf := <-closeFrameCh:
		require.NotNil(t, ccf)
		require.False(t, ccf.IsApplicationError)
		require.Equal(t, uint64(qerr.TransportParameterError), ccf.ErrorCode)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for CONNECTION_CLOSE")
	}
}

func TestQMuxALPNEnforcement(t *testing.T) {
	// ALPN configured and negotiated: ok.
	require.NoError(t, checkQMuxALPN(&tls.Config{NextProtos: []string{"h3"}}, tls.ConnectionState{NegotiatedProtocol: "h3"}))
	// No ALPN configured: out-of-band agreement assumed, no enforcement.
	require.NoError(t, checkQMuxALPN(&tls.Config{}, tls.ConnectionState{}))
	// ALPN configured but not negotiated: must abort.
	err := checkQMuxALPN(&tls.Config{NextProtos: []string{"h3"}}, tls.ConnectionState{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "ALPN")
}

func TestQMuxClientRequiresNegotiatedALPN(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	serverTLS, clientTLS := newQMuxTLSConfigs(t, "qmux-test")
	// The server doesn't configure ALPN, so the handshake succeeds without a negotiated protocol.
	serverTLS.NextProtos = nil
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	go func() {
		if conn, err := AcceptQMux(ctx, serverConn, serverTLS, nil); err == nil {
			conn.CloseWithError(0, "")
		}
	}()
	_, err := DialQMux(ctx, clientConn, clientTLS, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "ALPN")
}

func TestQMuxExchangeTransportParametersCoalescedFrames(t *testing.T) {
	c1, c2 := net.Pipe()
	t.Cleanup(func() { c1.Close(); c2.Close() })
	local := newQMuxTransportParameters(populateConfig(nil))

	go func() {
		// Read (and discard) the local QX_TRANSPORT_PARAMETERS record.
		_, _ = readQMuxRecord(c2, wire.DefaultMaxRecordSize, make([]byte, 0, int(wire.DefaultMaxRecordSize)))
		// Reply with a record that coalesces a STREAM frame after QX_TRANSPORT_PARAMETERS.
		peerParams := newQMuxTransportParameters(populateConfig(nil))
		payload, _ := (&wire.QXTransportParametersFrame{TransportParameters: peerParams.MarshalQMux()}).Append(nil, protocol.Version1)
		payload, _ = (&wire.StreamFrame{StreamID: 0, Data: []byte("coalesced"), DataLenPresent: true}).Append(payload, protocol.Version1)
		record, _ := appendQMuxRecord(nil, payload, wire.DefaultMaxRecordSize)
		_, _ = c2.Write(record)
	}()

	params, leftover, err := exchangeQMuxTransportParameters(c1, local)
	require.NoError(t, err)
	require.NotNil(t, params)
	require.NotEmpty(t, leftover)

	parser := wire.NewFrameParser(false, false, false)
	parser.SetSupportsQMux(true)
	frameType, l, err := parser.ParseType(leftover, protocol.Encryption1RTT)
	require.NoError(t, err)
	require.True(t, frameType.IsStreamFrameType())
	frame, n, err := parser.ParseStreamFrame(frameType, leftover[l:], protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, []byte("coalesced"), frame.Data)
	require.Equal(t, len(leftover)-l, n)
}

func TestEffectiveQMuxMaxRecordSizeCapsLargePeerValue(t *testing.T) {
	require.Equal(t,
		wire.DefaultMaxRecordSize,
		effectiveQMuxMaxRecordSize(wire.DefaultMaxRecordSize),
	)
	// The peer's value is capped so that a full record (Size prefix + payload)
	// still fits into a large packet buffer.
	capped := effectiveQMuxMaxRecordSize(protocol.MaxLargePacketBufferSize + 1)
	require.Equal(t,
		protocol.ByteCount(protocol.MaxLargePacketBufferSize)-protocol.ByteCount(quicvarint.Len(protocol.MaxLargePacketBufferSize)),
		capped,
	)
	require.LessOrEqual(t,
		int(capped)+quicvarint.Len(uint64(capped)),
		protocol.MaxLargePacketBufferSize,
	)
}

func newQMuxTLSConfigs(t *testing.T, alpn string) (*tls.Config, *tls.Config) {
	t.Helper()
	ca, caPrivateKey := generateQMuxCA(t)
	leafCert, leafPrivateKey := generateQMuxLeafCert(t, ca, caPrivateKey)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafCert.Raw},
			PrivateKey:  leafPrivateKey,
		}},
		NextProtos: []string{alpn},
	}
	root := x509.NewCertPool()
	root.AddCert(ca)
	clientTLS := &tls.Config{
		ServerName: "localhost",
		RootCAs:    root,
		NextProtos: []string{alpn},
	}
	return serverTLS, clientTLS
}

func generateQMuxCA(t *testing.T) (*x509.Certificate, crypto.PrivateKey) {
	t.Helper()
	certTempl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	caBytes, err := x509.CreateCertificate(rand.Reader, certTempl, certTempl, pub, priv)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caBytes)
	require.NoError(t, err)
	return ca, priv
}

func generateQMuxLeafCert(t *testing.T, ca *x509.Certificate, caPriv crypto.PrivateKey) (*x509.Certificate, crypto.PrivateKey) {
	t.Helper()
	certTempl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	certBytes, err := x509.CreateCertificate(rand.Reader, certTempl, ca, pub, caPriv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certBytes)
	require.NoError(t, err)
	return cert, priv
}

type closeTrackingConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeTrackingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestQMuxClosesUnderlyingConn(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	clientTrack := &closeTrackingConn{Conn: clientRaw, closed: make(chan struct{})}
	serverTrack := &closeTrackingConn{Conn: serverRaw, closed: make(chan struct{})}
	serverTLS, clientTLS := newQMuxTLSConfigs(t, "qmux-test")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	serverCh := make(chan *Conn, 1)
	go func() {
		conn, err := AcceptQMux(ctx, serverTrack, serverTLS, nil)
		if err != nil {
			serverCh <- nil
			return
		}
		serverCh <- conn
	}()
	client, err := DialQMux(ctx, clientTrack, clientTLS, nil)
	require.NoError(t, err)
	server := <-serverCh
	require.NotNil(t, server)

	require.NoError(t, client.CloseWithError(0, "bye"))

	// The local transport must be closed once the connection is closed.
	select {
	case <-clientTrack.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("client underlying conn not closed after CloseWithError")
	}
	// The peer also tears down (and closes its transport) on receiving the CONNECTION_CLOSE.
	select {
	case <-serverTrack.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("server underlying conn not closed after peer close")
	}
}

func TestQMuxPrunesStreamOffsets(t *testing.T) {
	client, server := newQMuxConnPair(t, nil)

	const numStreams = 5
	for range numStreams {
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			str, err := server.AcceptStream(context.Background())
			require.NoError(t, err)
			_, err = io.Copy(str, str) // echo back
			require.NoError(t, err)
			require.NoError(t, str.Close())
		}()

		str, err := client.OpenStreamSync(context.Background())
		require.NoError(t, err)
		_, err = str.Write([]byte("hello"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		data, err := io.ReadAll(str)
		require.NoError(t, err)
		require.Equal(t, []byte("hello"), data)
		<-serverDone
	}

	// Once streams complete, their receive-side offset tracking must be pruned on both ends.
	require.Eventually(t, func() bool {
		return client.qmux.streamOffsetCount() == 0 && server.qmux.streamOffsetCount() == 0
	}, 2*time.Second, 10*time.Millisecond)
}
