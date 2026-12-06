package connectors

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

type OnePasswordConnector struct{}

func (c *OnePasswordConnector) Name() string { return "1password" }

func (c *OnePasswordConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	vault := req.Asset.Metadata["vault"]
	item := req.Asset.Metadata["item"]
	field := req.Asset.Metadata["field"]
	if field == "" {
		field = "password"
	}
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage new %s secret in 1Password vault=%s item=%s", req.TargetAlg, vault, item)}, nil
	}
	if _, err := exec.LookPath("op"); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: 1password cli (op) not found")
	}
	if vault == "" || item == "" || strings.HasPrefix(vault, "-") || strings.HasPrefix(item, "-") || strings.HasPrefix(field, "-") {
		return PhaseResult{}, fmt.Errorf("obex: 1password connector requires valid metadata.vault, item, and field")
	}
	secret, err := randomSecret256()
	if err != nil {
		return PhaseResult{}, err
	}
	nextField := field + "_next"
	if err := opEditPasswordFieldViaStdin(ctx, vault, item, nextField, secret); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: op stage failed: %w", err)
	}
	return PhaseResult{
		Detail:   fmt.Sprintf("staged %s in 1Password %s/%s (%s)", req.NewKeyID, vault, item, nextField),
		Material: map[string]string{"vault": vault, "item": item, "field": field, "nextField": nextField},
	}, nil
}

func (c *OnePasswordConnector) Promote(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote 1Password secret to primary field"}, nil
	}
	vault, item, field, nextField := staged.Material["vault"], staged.Material["item"], staged.Material["field"], staged.Material["nextField"]
	valOut, err := exec.CommandContext(ctx, "op", "item", "get", item, "--vault", vault, "--fields", "label="+nextField, "--reveal").Output()
	if err != nil {
		return PhaseResult{}, err
	}
	if err := opEditPasswordFieldViaStdin(ctx, vault, item, field, strings.TrimSpace(string(valOut))); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: op promote failed: %w", err)
	}
	return PhaseResult{Detail: fmt.Sprintf("promoted %s to %s in 1Password %s/%s", req.NewKeyID, field, vault, item)}, nil
}

func (c *OnePasswordConnector) Verify(ctx context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	cmd := exec.CommandContext(ctx, "op", "item", "get", staged.Material["item"], "--vault", staged.Material["vault"], "--format", "json")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("obex: op verify failed: %s", string(out))
	}
	return nil
}

func (c *OnePasswordConnector) Retire(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run retire staged 1Password slot"}, nil
	}
	cmd := exec.CommandContext(ctx, "op", "item", "edit", staged.Material["item"], "--vault", staged.Material["vault"], staged.Material["nextField"]+"[delete]")
	if out, err := cmd.CombinedOutput(); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: op retire failed: %s", string(out))
	}
	return PhaseResult{Detail: "cleaned staged slot in 1Password"}, nil
}

func (c *OnePasswordConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error {
	return nil
}

func opEditPasswordFieldViaStdin(ctx context.Context, vault, item, fieldLabel, value string) error {
	raw, err := exec.CommandContext(ctx, "op", "item", "get", item, "--vault", vault, "--format", "json").Output()
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	fields, _ := doc["fields"].([]any)
	updated := false
	for _, elem := range fields {
		fm, ok := elem.(map[string]any)
		if !ok {
			continue
		}
		if fm["label"] == fieldLabel || fm["id"] == fieldLabel {
			fm["value"] = value
			fm["type"] = "CONCEALED"
			updated = true
			break
		}
	}
	if !updated {
		fields = append(fields, map[string]any{
			"id":    fieldLabel,
			"label": fieldLabel,
			"type":  "CONCEALED",
			"value": value,
		})
	}
	doc["fields"] = fields
	patched, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	defer clear(patched)
	cmd := exec.CommandContext(ctx, "op", "item", "edit", item, "--vault", vault)
	cmd.Stdin = bytes.NewReader(patched)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}

func randomSecret256() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString(b)
	clear(b)
	return s, nil
}
