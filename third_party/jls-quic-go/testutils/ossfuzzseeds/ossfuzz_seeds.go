package ossfuzzseeds

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
)

var ErrUnencodableDynamicCorpusArgs = errors.New("dynamic corpus arguments can't be encoded for OSS-Fuzz")

type Helper struct {
	*testing.F
	corpusDir string
	enabled   bool
}

func New(f *testing.F) *Helper {
	dir := os.Getenv("FUZZ_CORPUS_DIR")
	enabled := dir != ""

	h := &Helper{
		F:         f,
		corpusDir: dir,
		enabled:   enabled,
	}

	if enabled {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			f.Errorf("failed to create corpus directory %s: %v", dir, err)
		}
	}
	return h
}

func (h *Helper) Add(args ...any) {
	h.F.Add(args...)

	if h.enabled {
		h.writeCorpusEntry(args...)
	}
}

func (h *Helper) writeCorpusEntry(args ...any) {
	entry, err := CorpusEntry(args...)
	if err != nil {
		h.Errorf("failed to encode corpus entry: %v", err)
		return
	}

	filename := sha256Name(entry)
	path := filepath.Join(h.corpusDir, filename)

	h.Logf("writing corpus entry %s", path)

	if err := os.WriteFile(path, entry, 0o644); err != nil {
		h.Errorf("failed to write corpus entry %s: %v", path, err)
	}
}

func CorpusEntry(args ...any) ([]byte, error) {
	var fixed []byte
	var dynamic [][]byte
	for _, arg := range args {
		switch v := arg.(type) {
		case []byte:
			dynamic = append(dynamic, v)
		case string:
			dynamic = append(dynamic, []byte(v))
		default:
			var err error
			fixed, err = appendFixedSizeArg(fixed, arg)
			if err != nil {
				return nil, err
			}
		}
	}

	weights, err := dynamicSizeWeights(dynamic)
	if err != nil {
		return nil, err
	}

	entry := append(fixed, weights...)
	for _, data := range dynamic {
		entry = append(entry, data...)
	}
	return entry, nil
}

func appendFixedSizeArg(dst []byte, arg any) ([]byte, error) {
	switch v := arg.(type) {
	case bool:
		if v {
			return append(dst, 1), nil
		}
		return append(dst, 0), nil
	case int:
		return binary.BigEndian.AppendUint64(dst, uint64(int64(v))), nil
	case int8:
		return append(dst, byte(v)), nil
	case int16:
		return binary.BigEndian.AppendUint16(dst, uint16(v)), nil
	case int32:
		return binary.BigEndian.AppendUint32(dst, uint32(v)), nil
	case int64:
		return binary.BigEndian.AppendUint64(dst, uint64(v)), nil
	case uint:
		return binary.BigEndian.AppendUint64(dst, uint64(v)), nil
	case uint8:
		return append(dst, v), nil
	case uint16:
		return binary.BigEndian.AppendUint16(dst, v), nil
	case uint32:
		return binary.BigEndian.AppendUint32(dst, v), nil
	case uint64:
		return binary.BigEndian.AppendUint64(dst, v), nil
	case float32:
		return binary.BigEndian.AppendUint32(dst, math.Float32bits(v)), nil
	case float64:
		return binary.BigEndian.AppendUint64(dst, math.Float64bits(v)), nil
	default:
		return nil, fmt.Errorf("unsupported corpus argument type %T", arg)
	}
}

func dynamicSizeWeights(dynamic [][]byte) ([]byte, error) {
	n := len(dynamic)
	if n == 0 {
		return nil, nil
	}

	lengths := make([]int, n)
	total, maxLen := 0, 0
	for i, data := range dynamic {
		lengths[i] = len(data)
		total += len(data)
		if len(data) > maxLen {
			maxLen = len(data)
		}
	}

	if maxLen <= 255 {
		weights := make([]byte, n)
		for i, L := range lengths {
			weights[i] = byte(L)
		}
		return weights, nil
	}

	for sum := 1; sum <= 255*n; sum++ {
		if weights, ok := weightsForSum(lengths, total, sum); ok {
			return weights, nil
		}
	}
	return nil, fmt.Errorf("%w: lengths %v", ErrUnencodableDynamicCorpusArgs, lengths)
}

func weightsForSum(lengths []int, total, sum int) ([]byte, bool) {
	n := len(lengths)
	weights := make([]byte, n)
	his := make([]int, n-1)
	var prefLo, prefHi int
	for i, L := range lengths[:n-1] {
		lo := (L*sum + total - 1) / total
		hi := ((L+1)*sum - 1) / total
		if hi > 255 {
			hi = 255
		}
		if lo > hi {
			return nil, false
		}
		weights[i] = byte(lo)
		his[i] = hi
		prefLo += lo
		prefHi += hi
	}

	prefix := sum - 255
	if prefix < prefLo {
		prefix = prefLo
	}
	if prefix > prefHi || prefix > sum {
		return nil, false
	}
	slack := prefix - prefLo
	for i := 0; i < n-1 && slack > 0; i++ {
		add := his[i] - int(weights[i])
		if add > slack {
			add = slack
		}
		weights[i] += byte(add)
		slack -= add
	}
	weights[n-1] = byte(sum - prefix)
	return weights, true
}

func sha256Name(entry []byte) string {
	h := sha256.New()
	h.Write(entry)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}
