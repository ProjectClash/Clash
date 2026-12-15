package quicvarint

import (
	"bytes"
	"io"
)

type Reader interface {
	io.ByteReader
	io.Reader
}

var _ Reader = &bytes.Reader{}

type Peeker interface {
	Peek(b []byte) (int, error)
}

func Peek(p Peeker) (uint64, error) {
	var b [8]byte

	if _, err := p.Peek(b[:1]); err != nil {
		return 0, err
	}

	l := 1 << (b[0] >> 6)
	if l == 1 {
		return uint64(b[0] & 0b00111111), nil
	}
	if _, err := p.Peek(b[:l]); err != nil {
		return 0, err
	}
	val, _, err := Parse(b[:l])
	return val, err
}

type byteReader struct {
	io.Reader
}

var _ Reader = &byteReader{}

func NewReader(r io.Reader) Reader {
	if r, ok := r.(Reader); ok {
		return r
	}
	return &byteReader{r}
}

func (r *byteReader) ReadByte() (byte, error) {
	var b [1]byte
	var n int
	var err error
	for n == 0 && err == nil {
		n, err = r.Read(b[:])
	}

	if n == 1 && err == io.EOF {
		err = nil
	}
	return b[0], err
}

type Writer interface {
	io.ByteWriter
	io.Writer
}

var _ Writer = &bytes.Buffer{}

type byteWriter struct {
	io.Writer
}

var _ Writer = &byteWriter{}

func NewWriter(w io.Writer) Writer {
	if w, ok := w.(Writer); ok {
		return w
	}
	return &byteWriter{w}
}

func (w *byteWriter) WriteByte(c byte) error {
	_, err := w.Write([]byte{c})
	return err
}
