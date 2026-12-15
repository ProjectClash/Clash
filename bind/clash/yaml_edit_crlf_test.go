package clash

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const crlfConfigLF = `# from the panel
mixed-port: 7890
proxies:
  - {name: a, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-128-gcm, password: x}
  - {name: b, type: ss, server: 192.0.2.2, port: 8388, cipher: aes-128-gcm, password: y}
  - name: c
    type: direct
proxy-groups:
  - {name: Proxy, type: select, proxies: [a, b, c]}
rules:
  - MATCH,Proxy
`

func toCRLF(text string) string { return strings.ReplaceAll(text, "\n", "\r\n") }

func assertPureCRLF(t *testing.T, what, text string) {
	t.Helper()
	if strings.Count(text, "\r") != strings.Count(text, "\r\n") || strings.Count(text, "\n") != strings.Count(text, "\r\n") {
		t.Fatalf("%s is not pure CRLF:\n%q", what, text)
	}
}

func TestEditYAMLPureCRLFSetsDialerProxyAndWritesCRLF(t *testing.T) {
	original := toCRLF(crlfConfigLF)
	cases := []struct{ path, op, value string }{
		{`["proxies",0,"dialer-proxy"]`, "insert", `"b"`},
		{`["proxies",2,"dialer-proxy"]`, "insert", `"a"`},
		{`["mixed-port"]`, "set", `7891`},
		{`["proxies",1]`, "delete", ``},
		{`["rules",0]`, "insert", `"DOMAIN-SUFFIX,example.com,DIRECT"`},
		{`["proxies",2,"name"]`, "set", `"x\ny\n"`},
	}
	for _, c := range cases {
		twin := runYAMLEdit(t, crlfConfigLF, c.path, c.op, c.value)
		if !twin.OK {
			t.Fatalf("%s %s on the LF twin refused: %s %s", c.op, c.path, twin.Code, twin.Message)
		}
		got := runYAMLEdit(t, original, c.path, c.op, c.value)
		if !got.OK {
			t.Fatalf("%s %s on the CRLF text refused: %s %s", c.op, c.path, got.Code, got.Message)
		}
		if want := toCRLF(twin.Text); got.Text != want {
			t.Fatalf("%s %s:\n--- got ---\n%q\n--- want ---\n%q", c.op, c.path, got.Text, want)
		}
		assertPureCRLF(t, c.op+" "+c.path, got.Text)
	}
	got := runYAMLEdit(t, original, `["proxies",0,"dialer-proxy"]`, "insert", `"b"`)
	want := strings.Replace(original,
		"password: x}\r\n", "password: x, dialer-proxy: b}\r\n", 1)
	if got.Text != want {
		t.Fatalf("dialer-proxy:\n--- got ---\n%q\n--- want ---\n%q", got.Text, want)
	}
}

func TestEditYAMLPureCRLFEditsTwiceInARow(t *testing.T) {
	first := runYAMLEdit(t, toCRLF(crlfConfigLF), `["proxies",0,"dialer-proxy"]`, "insert", `"b"`)
	if !first.OK {
		t.Fatalf("first edit refused: %s %s", first.Code, first.Message)
	}
	second := runYAMLEdit(t, first.Text, `["proxies",1,"dialer-proxy"]`, "insert", `"a"`)
	if !second.OK {
		t.Fatalf("second edit refused: %s %s", second.Code, second.Message)
	}
	want := strings.Replace(first.Text, "password: y}\r\n", "password: y, dialer-proxy: a}\r\n", 1)
	if second.Text != want {
		t.Fatalf("second edit:\n--- got ---\n%q\n--- want ---\n%q", second.Text, want)
	}
}

func TestEditYAMLPureCRLFValueWithCarriageReturnStaysEscaped(t *testing.T) {
	for _, value := range []string{"b\rc", "b\r\nc", "\r"} {
		encoded, _ := json.Marshal(value)
		got := runYAMLEdit(t, toCRLF(crlfConfigLF), `["proxies",2,"name"]`, "set", string(encoded))
		if !got.OK {
			t.Fatalf("%q refused: %s %s", value, got.Code, got.Message)
		}
		assertPureCRLF(t, fmt.Sprintf("value %q", value), got.Text)
		var read map[string]any
		if err := yaml.Unmarshal([]byte(got.Text), &read); err != nil {
			t.Fatalf("%q: the edited text does not parse: %v", value, err)
		}
		name := read["proxies"].([]any)[2].(map[string]any)["name"]
		if name != value {
			t.Fatalf("%q read back as %q", value, name)
		}
	}
}

func TestEditYAMLPureCRLFRefusesASurgeryThatLeavesALoneCarriageReturn(t *testing.T) {
	yamlEditSurgeryFault = func(text string) string {
		return strings.Replace(text, "type: direct\r\n", "type: direct\r\r\n", 1)
	}
	defer func() { yamlEditSurgeryFault = nil }()
	got := runYAMLEdit(t, toCRLF(crlfConfigLF), `["mixed-port"]`, "set", `7891`)
	if got.OK || got.Code != "unsupportedStyle" || !strings.Contains(got.Message, "carriage returns") {
		t.Fatalf("a lone CR from the surgery: ok=%v code=%q message=%q", got.OK, got.Code, got.Message)
	}
}

func TestEditYAMLStillRefusesLoneAndMixedCarriageReturns(t *testing.T) {
	for name, text := range map[string]string{
		"lone CR":              "mode: rule\rport: 1\n",
		"CRLF then LF":         "mode: rule\r\nport: 1\n",
		"LF then CRLF":         "mode: rule\nport: 1\r\n",
		"CR at the end":        "mode: rule\r\nport: 1\r",
		"CR before CRLF":       "mode: rule\r\r\nport: 1\r\n",
		"no final line ending": "mode: rule\r\nport: 1",
	} {
		got := runYAMLEdit(t, text, `["mode"]`, "set", `"global"`)
		if name == "no final line ending" {
			if !got.OK || got.Text != "mode: global\r\nport: 1" {
				t.Fatalf("%s: ok=%v text=%q code=%q", name, got.OK, got.Text, got.Code)
			}
			continue
		}
		if got.OK || got.Code != "unsupportedStyle" || !strings.Contains(got.Message, "carriage returns") {
			t.Fatalf("%s: ok=%v code=%q message=%q", name, got.OK, got.Code, got.Message)
		}
	}
}

func TestYAMLOutlinePureCRLFRangesCutTheOriginal(t *testing.T) {
	original := toCRLF(crlfConfigLF)
	box, err := YAMLOutlineForIOS(original)
	if err != nil {
		t.Fatal(err)
	}
	var outline yamlOutlineAnswer
	if err := json.Unmarshal([]byte(box.Value), &outline); err != nil {
		t.Fatal(err)
	}
	twinBox, err := YAMLOutlineForIOS(crlfConfigLF)
	if err != nil {
		t.Fatal(err)
	}
	if !outline.OK || box.Value != twinBox.Value {
		t.Fatalf("outline of the CRLF text:\n%s\nof its LF twin:\n%s", box.Value, twinBox.Value)
	}
	lines := strings.Split(strings.TrimSuffix(original, "\r\n"), "\r\n")
	cut := func(start, end int) string { return strings.Join(lines[start-1:end], "\r\n") }
	for _, section := range outline.Sections {
		if section.Key != "proxies" {
			continue
		}
		wants := []string{
			"  - {name: a, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-128-gcm, password: x}",
			"  - {name: b, type: ss, server: 192.0.2.2, port: 8388, cipher: aes-128-gcm, password: y}",
			"  - name: c\r\n    type: direct",
		}
		if len(section.Items) != len(wants) {
			t.Fatalf("proxies items: %+v", section.Items)
		}
		for i, item := range section.Items {
			if got := cut(item.Start, item.End); got != wants[i] {
				t.Fatalf("item %d (lines %d-%d): %q, want %q", i, item.Start, item.End, got, wants[i])
			}
		}
		return
	}
	t.Fatalf("no proxies section: %s", box.Value)
}

func TestPureCRLFAcrossTheEditorExports(t *testing.T) {
	original := toCRLF(crlfConfigLF)

	outline, err := YAMLOutlineForIOSWithOptions(original, `{"document":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outline.Value, `"ok":true`) {
		t.Fatalf("outline with options: %s", outline.Value)
	}

	edited, err := EditYAMLForIOSWithOptions(original, `["proxies",0,"dialer-proxy"]`, "insert", `"b"`, `{"document":true,"validateShape":true}`)
	if err != nil {
		t.Fatal(err)
	}
	var withOptions struct {
		OK   bool   `json:"ok"`
		Text string `json:"text"`
		Code string `json:"code"`
	}
	if err := json.Unmarshal([]byte(edited.Value), &withOptions); err != nil {
		t.Fatal(err)
	}
	if !withOptions.OK {
		t.Fatalf("edit with options refused: %s", edited.Value)
	}
	assertPureCRLF(t, "edit with options", withOptions.Text)

	handle, err := OpenDocumentForIOS(original)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	answer, err := handle.Edit(`["proxies",0,"dialer-proxy"]`, "insert", `"b"`)
	if err != nil {
		t.Fatal(err)
	}
	var out yamlEditOutcome
	if err := json.Unmarshal([]byte(answer.Value), &out); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(original, "password: x}\r\n", "password: x, dialer-proxy: b}\r\n", 1)
	if !out.OK || out.Text != want {
		t.Fatalf("handle edit: ok=%v code=%q\n--- got ---\n%q\n--- want ---\n%q", out.OK, out.Code, out.Text, want)
	}
	again, err := handle.Edit(`["proxies",2,"dialer-proxy"]`, "insert", `"a"`)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(again.Value), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK {
		t.Fatalf("handle second edit refused: %s %s", out.Code, out.Message)
	}
	assertPureCRLF(t, "handle second edit", out.Text)
	text, err := handle.Text()
	if err != nil {
		t.Fatal(err)
	}
	if text.Value != out.Text {
		t.Fatalf("handle text %q, last edit %q", text.Value, out.Text)
	}
}

func TestCompileCheckPureCRLFNamesTheLine(t *testing.T) {
	setupConfigPipelineTest(t)
	lf := "mode: rule\ntun:\n  mtu: nope\n"
	answer := func(text string) compileCheckResult {
		t.Helper()
		box, err := CompileCheckForIOS(text, "")
		if err != nil {
			t.Fatal(err)
		}
		var result compileCheckResult
		if err := json.Unmarshal([]byte(box.Value), &result); err != nil || result.OK || len(result.Errors) != 1 {
			t.Fatalf("%q: %s", text, box.Value)
		}
		return result
	}
	twin, crlf := answer(lf), answer(toCRLF(lf))
	if twin.Errors[0].Line != 3 || !reflectDeepEqualJSON(t, crlf, twin) {
		t.Fatalf("CRLF %+v, LF twin %+v", crlf.Errors[0], twin.Errors[0])
	}
	if lone := answer("mode: rule\rtun:\n  mtu: nope\n"); lone.Errors[0].Line != 0 {
		t.Fatalf("a lone CR: line %d", lone.Errors[0].Line)
	}
}

func reflectDeepEqualJSON(t *testing.T, a, b any) bool {
	t.Helper()
	x, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(x) == string(y)
}
