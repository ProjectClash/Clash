package http3


import (
	"compress/gzip"
	"io"
)

type gzipReader struct {
	body io.ReadCloser
	zr   *gzip.Reader
	zerr error
}

func newGzipReader(body io.ReadCloser) io.ReadCloser {
	return &gzipReader{body: body}
}

func (gz *gzipReader) Read(p []byte) (n int, err error) {
	if gz.zerr != nil {
		return 0, gz.zerr
	}
	if gz.zr == nil {
		gz.zr, err = gzip.NewReader(gz.body)
		if err != nil {
			gz.zerr = err
			return 0, err
		}
	}
	return gz.zr.Read(p)
}

func (gz *gzipReader) Close() error {
	return gz.body.Close()
}
