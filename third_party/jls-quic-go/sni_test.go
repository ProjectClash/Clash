package quic

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	mrand "github.com/metacubex/randv2"
	"github.com/metacubex/jls-tls"
	"io"
	"testing"

	"github.com/metacubex/jls-quic-go/internal/protocol"
	"github.com/metacubex/jls-quic-go/internal/testdata"
	"golang.org/x/crypto/cryptobyte"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func checkClientHello(clientHello []byte) error {
	conn := tls.QUICServer(&tls.QUICConfig{
		TLSConfig: testdata.GetTLSConfig(),
	})
	if err := conn.Start(context.Background()); err != nil {
		return err
	}
	defer conn.Close()
	return conn.HandleData(tls.QUICEncryptionLevelInitial, clientHello)
}

func getClientHello(serverName string) ([]byte, error) {
	c := tls.QUICClient(&tls.QUICConfig{
		TLSConfig: &tls.Config{
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: serverName == "",
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		},
	})
	b := make([]byte, mrand.IntN(200))
	rand.Read(b)
	c.SetTransportParameters(b)
	if err := c.Start(context.Background()); err != nil {
		return nil, err
	}

	ev := c.NextEvent()
	if ev.Kind != tls.QUICWriteData {
		return nil, fmt.Errorf("expected QUICWriteData event, got %v", ev.Kind)
	}
	if err := checkClientHello(ev.Data); err != nil {
		return nil, err
	}
	return ev.Data, nil
}

func getClientHelloWithECH(serverName string) ([]byte, error) {
	const (
		DHKEM_X25519_HKDF_SHA256 = 0x20
		KDF_HKDF_SHA256          = 1
		AEAD_AES_128_GCM         = 1
	)

	marshalECHConfig := func(id uint8, pubKey []byte, publicName string, maxNameLen uint8) []byte {
		builder := cryptobyte.NewBuilder(nil)
		builder.AddUint16(extTypeECH)
		builder.AddUint16LengthPrefixed(func(builder *cryptobyte.Builder) {
			builder.AddUint8(id)
			builder.AddUint16(DHKEM_X25519_HKDF_SHA256)
			builder.AddUint16LengthPrefixed(func(builder *cryptobyte.Builder) { builder.AddBytes(pubKey) })
			builder.AddUint16LengthPrefixed(func(builder *cryptobyte.Builder) {
				builder.AddUint16(KDF_HKDF_SHA256)
				builder.AddUint16(AEAD_AES_128_GCM)
			})
			builder.AddUint8(maxNameLen)
			builder.AddUint8LengthPrefixed(func(builder *cryptobyte.Builder) {
				builder.AddBytes([]byte(publicName))
			})
			builder.AddUint16(0)
		})

		return builder.BytesOrPanic()
	}

	echKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	echConfig := marshalECHConfig(42, echKey.PublicKey().Bytes(), serverName, 32)

	builder := cryptobyte.NewBuilder(nil)
	builder.AddUint16LengthPrefixed(func(builder *cryptobyte.Builder) { builder.AddBytes(echConfig) })

	c := tls.QUICClient(&tls.QUICConfig{
		TLSConfig: &tls.Config{
			ServerName:                     serverName,
			MinVersion:                     tls.VersionTLS13,
			EncryptedClientHelloConfigList: builder.BytesOrPanic(),
			InsecureSkipVerify:             serverName == "",
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		},
	})
	b := make([]byte, mrand.IntN(200))
	rand.Read(b)
	c.SetTransportParameters(b)
	if err := c.Start(context.Background()); err != nil {
		return nil, err
	}

	ev := c.NextEvent()
	if ev.Kind != tls.QUICWriteData {
		return nil, fmt.Errorf("expected QUICWriteData event, got %v", ev.Kind)
	}
	if err := checkClientHello(ev.Data); err != nil {
		return nil, err
	}
	return ev.Data, nil
}

func shuffleClientHelloExtensions(t testing.TB, clientHello []byte) []byte {
	t.Helper()

	if len(clientHello) < 4 || clientHello[0] != 0x01 {
		t.Fatalf("not a ClientHello")
	}

	length := uint32(clientHello[1])<<16 | uint32(clientHello[2])<<8 | uint32(clientHello[3])
	require.Equal(t, 4+int(length), len(clientHello))

	body := clientHello[4 : 4+length]
	var pos int
	require.Greater(t, len(body), pos+2)
	pos += 2
	require.Greater(t, len(body), pos+32)
	pos += 32
	require.Greater(t, len(body), pos+1)
	sessionIDLen := int(body[pos])
	pos += 1
	require.Greater(t, len(body), pos+sessionIDLen)
	pos += sessionIDLen
	require.Greater(t, len(body), pos+2)
	cipherSuitesLen := int(body[pos])<<8 | int(body[pos+1])
	pos += 2
	require.Greater(t, len(body), pos+cipherSuitesLen)
	pos += cipherSuitesLen
	require.Greater(t, len(body), pos+1)
	compressionMethodsLen := int(body[pos])
	pos += 1
	require.Greater(t, len(body), pos+compressionMethodsLen)
	pos += compressionMethodsLen

	if pos+2 > len(body) {
		return clientHello
	}
	extensionsLen := int(body[pos])<<8 | int(body[pos+1])
	pos += 2
	require.Equal(t, pos+extensionsLen, len(body))
	extensionsData := body[pos : pos+extensionsLen]

	var extensions [][]byte
	var extPos int
	for extPos < extensionsLen {
		require.Greater(t, extensionsLen, extPos+4)
		extLen := int(extensionsData[extPos+2])<<8 | int(extensionsData[extPos+3])
		require.LessOrEqual(t, extPos+4+extLen, extensionsLen)
		extData := extensionsData[extPos : extPos+4+extLen]
		extensions = append(extensions, extData)
		extPos += 4 + extLen
	}

	mrand.Shuffle(len(extensions), func(i, j int) {
		extensions[i], extensions[j] = extensions[j], extensions[i]
	})

	var newExtensionsData []byte
	for _, ext := range extensions {
		newExtensionsData = append(newExtensionsData, ext...)
	}

	prefix := body[:pos]
	newBody := append(prefix, newExtensionsData...)
	newClientHello := []byte{0x01}
	lengthBytes := clientHello[1:4]
	newClientHello = append(newClientHello, lengthBytes...)
	newClientHello = append(newClientHello, newBody...)
	if err := checkClientHello(newClientHello); err != nil {
		t.Fatalf("invalid ClientHello: %v", err)
	}
	return newClientHello
}

func TestFindSNI(t *testing.T) {
	t.Run("without SNI", func(t *testing.T) {
		testFindSNI(t, "")
	})
	t.Run("without subdomain", func(t *testing.T) {
		testFindSNI(t, "quic-go.net")
	})
	t.Run("with subdomain", func(t *testing.T) {
		testFindSNI(t, "sub.do.ma.in.quic-go.net")
	})
}

func testFindSNI(t *testing.T, serverName string) {
	clientHello, err := getClientHello(serverName)
	require.NoError(t, err)
	sniPos, sniLen, echPos, err := findSNIAndECH(clientHello)
	require.NoError(t, err)
	assert.Equal(t, -1, echPos)
	if serverName == "" {
		require.Equal(t, -1, sniPos)
		return
	}
	assert.Equal(t, len(serverName), sniLen)
	require.NotEqual(t, -1, sniPos)
	require.Equal(t, serverName, string(clientHello[sniPos:sniPos+sniLen]))

	for i := range clientHello {
		_, _, _, err := findSNIAndECH(clientHello[:i])
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	}
}

func TestFindSNIWithECH(t *testing.T) {
	const serverName = "public.example"
	clientHello, err := getClientHelloWithECH(serverName)
	require.NoError(t, err)
	clientHello = shuffleClientHelloExtensions(t, clientHello)
	sniPos, sniLen, echPos, err := findSNIAndECH(clientHello)
	require.NoError(t, err)
	require.NotEqual(t, -1, echPos)
	require.Equal(t, uint16(extTypeECH), binary.BigEndian.Uint16(clientHello[echPos:echPos+2]))
	assert.Equal(t, len(serverName), sniLen)
	require.NotEqual(t, -1, sniPos)
	require.Equal(t, serverName, string(clientHello[sniPos:sniPos+sniLen]))

	for i := range clientHello {
		_, _, _, err := findSNIAndECH(clientHello[:i])
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	}
}

func FuzzFindSNI(f *testing.F) {
	addSeed := func(serverName string, maxSize int) {
		ch, err := getClientHello(serverName)
		require.NoError(f, err)
		f.Add(ch, maxSize)
	}
	addSeedWithECH := func(serverName string, maxSize int) {
		ch, err := getClientHelloWithECH(serverName)
		require.NoError(f, err)
		f.Add(ch, maxSize)
	}

	addSeed("", 10)
	addSeed("google.com", 20)
	addSeed("sub.do.ma.in.quic-go.net", 30)
	addSeedWithECH("quic-go.net", 40)

	f.Fuzz(func(t *testing.T, data []byte, maxSize int) {
		cs := newInitialCryptoStream(true)
		if _, err := cs.Write(data); err != nil {
			return
		}
		segments := make(map[protocol.ByteCount][]byte)
		if !cs.HasData() {
			return
		}
		for cs.HasData() {
			f := cs.PopCryptoFrame(5 + protocol.ByteCount(maxSize))
			if f == nil {
				return
			}
			segments[f.Offset] = f.Data
		}
		reassembled := reassembleCryptoData(t, segments)
		require.Equal(t, data, reassembled)
	})
}
