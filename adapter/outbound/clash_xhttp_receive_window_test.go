package outbound

import (
	"reflect"
	"strings"
	"testing"
)

func TestXHTTPHasNoReceiveWindowField(t *testing.T) {
	for _, options := range []any{XHTTPOptions{}, XHTTPDownloadSettings{}, XHTTPReuseSettings{}} {
		typ := reflect.TypeOf(options)
		for i := 0; i < typ.NumField(); i++ {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("proxy"), ",")
			if name == "max-receive-buffer-per-stream" {
				t.Errorf("%s.%s reads %s (upstream #3331 is not taken here)", typ.Name(), typ.Field(i).Name, name)
			}
		}
	}
}
