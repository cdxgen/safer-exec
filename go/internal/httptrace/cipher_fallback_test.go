package httptrace

import "testing"

func TestCipherNameByID(t *testing.T) {
	name, ok := CipherNameByID(0x1301)
	if !ok || name != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("expected TLS_AES_128_GCM_SHA256, got %q (ok=%v)", name, ok)
	}
	name, ok = CipherNameByID(0xC02F)
	if !ok || name != "ECDHE-RSA-AES128-GCM-SHA256" {
		t.Errorf("expected ECDHE-RSA-AES128-GCM-SHA256, got %q (ok=%v)", name, ok)
	}
	_, ok = CipherNameByID(0x0000)
	if ok {
		t.Error("expected ok=false for unknown ID")
	}
}
