package runtimecli

import (
	"bytes"
	"testing"
)

func TestBootTextEscapesGuestTerminalControls(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	data := []byte("boot\n\tline\r\x1b[31m\x00\xff")
	if err := writeBootText(&out, data); err != nil {
		t.Fatal(err)
	}
	if want := "boot\n\tline\\r\\x1b[31m\\x00\\xff"; out.String() != want {
		t.Fatalf("unsafe or changed console text: %q", out.String())
	}
}
