package clash

import (
	"net/http"
	"strings"
	"testing"
	"time"

	coreListener "github.com/ProjectClash/Clash/listener"
	LC "github.com/ProjectClash/Clash/listener/config"
)

func TestPatchConfigsTakesTunLoopbackAddressExceptOnIOS(t *testing.T) {
	for _, testCase := range []struct {
		profile runtimeProfile
		takes   bool
	}{
		{runtimeProfileIOSPacketTunnel, false},
		{runtimeProfileMacOSPacketTunnel, true},
		{runtimeProfileTVOSPacketTunnel, true},
	} {
		t.Run(testCase.profile.String(), func(t *testing.T) {
			withRuntimeProfile(t, testCase.profile)
			previous := coreListener.LastTunConf
			coreListener.LastTunConf = LC.Tun{}
			t.Cleanup(func() { coreListener.LastTunConf = previous })

			addr := "127.0.0.1:" + freeLoopbackPort(t)
			path := shortClashSocketPath(t)
			if err := startControlPlane(controllerConfig(t, addr), path); err != nil {
				t.Fatalf("startControlPlane: %v", err)
			}
			t.Cleanup(func() { stopClashAPI(path) })

			request, err := http.NewRequest(http.MethodPatch, "http://"+addr+"/configs",
				strings.NewReader(`{"tun":{"enable":false,"loopback-address":["10.7.0.1"]}}`))
			if err != nil {
				t.Fatal(err)
			}
			response, err := (&http.Client{Timeout: 3 * time.Second}).Do(request)
			if err != nil {
				t.Fatalf("PATCH /configs: %v", err)
			}
			_ = response.Body.Close()
			if response.StatusCode != http.StatusNoContent {
				t.Fatalf("PATCH /configs = %d; nothing below was measured", response.StatusCode)
			}
			if took := len(coreListener.LastTunConf.LoopbackAddress) == 1; took != testCase.takes {
				t.Errorf("%s: PATCH /configs took tun.loopback-address = %v, want %v (%v)",
					testCase.profile, took, testCase.takes, coreListener.LastTunConf.LoopbackAddress)
			}
		})
	}
}
