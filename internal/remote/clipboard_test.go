package remote

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyToHostClipboardCustomCommand(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "clip.txt")
	script := filepath.Join(dir, "clip.sh")
	body := "#!/bin/sh\ncat > \"" + outPath + "\"\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OBEX_CLIPBOARD_CMD", script)

	if !CopyToHostClipboard(context.Background(), "hello-obex") {
		t.Fatalf("expected CopyToHostClipboard to succeed with custom command")
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello-obex" {
		t.Fatalf("clipboard got %q want %q", string(got), "hello-obex")
	}
	if CopyToHostClipboard(context.Background(), "   ") {
		t.Fatalf("expected blank text to return false")
	}
}

func TestCopyToHostClipboardMissingCustomCommand(t *testing.T) {
	t.Setenv("OBEX_CLIPBOARD_CMD", "/nonexistent/obex-clip-cmd")
	if CopyToHostClipboard(context.Background(), "hello") {
		t.Fatalf("expected missing custom command to return false")
	}
}
