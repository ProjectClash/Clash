package outbound

import (
	"context"
	"encoding/base64"
	"sync"
	"testing"

	"github.com/ProjectClash/Clash/component/ech"
)

func TestATuicDialCarriesTheNodesECH(t *testing.T) {
	option := clashTuicOption()
	option.ECHOpts = ECHOptions{Enable: true, Config: base64.StdEncoding.EncodeToString([]byte("ech config list"))}
	node := clashTuicNode(t, option)
	if node.echConfig == nil {
		t.Fatal("the node parsed no ECH configuration")
	}

	var mu sync.Mutex
	var asked []string
	node.echConfig = &ech.Config{GetEncryptedClientHelloConfigList: func(_ context.Context, serverName string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, serverName)
		return []byte("ech config list"), nil
	}}
	_ = clashTuicDial(node)

	mu.Lock()
	defer mu.Unlock()
	if len(asked) == 0 {
		t.Fatal("the dial never asked the node's ECH configuration: ech-opts does nothing on TUIC")
	}
	for _, serverName := range asked {
		if serverName != option.SNI {
			t.Errorf("ECH was asked for %q, want the server name the dial greets, %q", serverName, option.SNI)
		}
	}
	built := node.clashConfigs.built.Load()
	if built == nil {
		t.Fatal("the dial built no configuration")
	}
	if built.tls.EncryptedClientHelloConfigList != nil {
		t.Error("the configuration kept for the node's next dials holds one dial's ECH list")
	}
}
