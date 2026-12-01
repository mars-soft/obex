package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/playbook"
)

func TestMCPStdioGenerateValidateAndSavePlaybook(t *testing.T) {
	dir := t.TempDir()
	invStore, err := inventory.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pbStore, err := playbook.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(invStore, pbStore)

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"obex_generate_starter_playbook","arguments":{"template":"tailscale-yeet-device","params":{"id":"yeet-laptop","device_id":"node-123"}}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(reqs), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d: %s", len(lines), out.String())
	}

	var genResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &genResp); err != nil {
		t.Fatal(err)
	}
	if genResp.Result.IsError || len(genResp.Result.Content) == 0 {
		t.Fatalf("starter generation failed: %s", lines[2])
	}

	savePayload := map[string]any{
		"playbook": json.RawMessage(genResp.Result.Content[0].Text),
	}
	saveArgs, _ := json.Marshal(savePayload)
	saveResp := srv.Handle(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("4"),
		Method:  "tools/call",
		Params:  mustMarshal(map[string]any{"name": "obex_save_playbook", "arguments": json.RawMessage(saveArgs)}),
	})
	if saveResp == nil || saveResp.Error != nil {
		t.Fatalf("save failed: %+v", saveResp)
	}

	saved, err := pbStore.Get("yeet-laptop")
	if err != nil {
		t.Fatalf("expected saved playbook yeet-laptop: %v", err)
	}
	if saved.IsApproved() {
		t.Fatal("MCP agent must never auto-approve saved playbooks")
	}

	_, _ = invStore.UpsertAssets([]inventory.Asset{
		{
			ID: "a-msg", Name: "APP_MSG_ENCRYPTION_SECRET",
			Metadata: map[string]string{
				"dopplerProject": "demo", "dopplerConfig": "prd", "kind": "key", "issuer": "Doppler",
				"env": "APP_MSG_ENCRYPTION_SECRET", "previousEnv": "APP_MSG_ENCRYPTION_SECRET_PREVIOUS",
				"versionEnv": "APP_MSG_ENCRYPTION_KEY_VERSION", "previousVersionEnv": "APP_MSG_ENCRYPTION_KEY_VERSION_PREVIOUS",
			},
		},
	})
	scafResp := srv.Handle(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("5"),
		Method:  "tools/call",
		Params:  mustMarshal(map[string]any{"name": "obex_scaffold_playbooks", "arguments": map[string]any{"writeDrafts": true}}),
	})
	if scafResp == nil || scafResp.Error != nil {
		t.Fatalf("scaffold failed: %+v", scafResp)
	}
	list, _ := pbStore.List()
	if len(list) < 2 {
		t.Fatalf("expected scaffolded draft saved alongside yeet-laptop, got %d", len(list))
	}

	// M1: obex_dry_run_playbook validates offline without host vault tokens
	dryResp := srv.Handle(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("6"),
		Method:  "tools/call",
		Params:  mustMarshal(map[string]any{"name": "obex_dry_run_playbook", "arguments": map[string]any{"id": "yeet-laptop"}}),
	})
	if dryResp == nil || dryResp.Error != nil {
		t.Fatalf("offline dry-run failed: %+v", dryResp)
	}
}

func mustMarshal(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
