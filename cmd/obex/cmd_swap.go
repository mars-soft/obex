package main

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/profile"
	"github.com/mars-soft/obex/pkg/keyring"
)

func cmdPlan(stateDir string, args []string) error {
	fs := flag.NewFlagSet("plan", flag.ExitOnError)
	profName := fs.String("profile", "pq-hybrid-2026", "target crypto profile")
	force := fs.Bool("force-all", false, "rotate compliant assets too")
	algFlag := fs.String("alg", "", "override target algorithm (e.g. EdDSA, ES256, ES384, HS256, HS384, HS512, ML-DSA-65, ML-DSA-87, aes-256-gcm, chacha20-poly1305, xchacha20-poly1305)")
	slotAlgFlag := fs.String("slot-alg", "", "comma-separated per-slot algorithm overrides (e.g. sign.software=ML-DSA-87,aead=xchacha20-poly1305)")
	assetFlag := fs.String("asset", "", "comma-separated asset IDs to target")
	scopeFlag := fs.String("scope", "", "comma-separated scopes or prefixes")
	_ = fs.Parse(args)

	slotOverrides, err := parseSlotOverrides(*slotAlgFlag)
	if err != nil {
		return err
	}
	store, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	prof, err := profile.Resolve(*profName)
	if err != nil {
		return err
	}
	snap, err := store.LoadSnapshot()
	if err != nil {
		return err
	}
	assets := filterCLIAssets(snap.Assets, *assetFlag, *scopeFlag)
	plan, err := engine.BuildPlanWithOptions(assets, prof, engine.PlanOptions{
		ForceRotateAll: *force,
		TargetAlg:      *algFlag,
		SlotOverrides:  slotOverrides,
	})
	if err != nil {
		return err
	}
	return printJSON(plan)
}

func cmdSwap(stateDir string, args []string) error {
	fs := flag.NewFlagSet("swap", flag.ExitOnError)
	profName := fs.String("profile", "pq-hybrid-2026", "target crypto profile")
	force := fs.Bool("force-all", false, "rotate compliant assets too")
	dryRun := fs.Bool("dry-run", true, "simulate 3-phase swap without mutating")
	algFlag := fs.String("alg", "", "override target algorithm (e.g. EdDSA, ES256, ES384, HS256, HS384, HS512, ML-DSA-65, ML-DSA-87, aes-256-gcm, chacha20-poly1305, xchacha20-poly1305)")
	slotAlgFlag := fs.String("slot-alg", "", "comma-separated per-slot algorithm overrides (e.g. sign.software=ML-DSA-87,aead=xchacha20-poly1305)")
	graceFlag := fs.String("grace", "", "override 1x TTL grace duration (e.g. 1h, 24h, 0s for immediate)")
	immediateFlag := fs.Bool("immediate", false, "immediately revoke old keys without waiting for TTL or re-encryption (breach mode)")
	assetFlag := fs.String("asset", "", "comma-separated asset IDs to target")
	scopeFlag := fs.String("scope", "", "comma-separated scopes or prefixes (e.g. repo:app, host:, broker:github)")
	_ = fs.Parse(args)

	slotOverrides, err := parseSlotOverrides(*slotAlgFlag)
	if err != nil {
		return err
	}
	var grace time.Duration
	immediate := *immediateFlag
	if strings.TrimSpace(*graceFlag) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(*graceFlag))
		if err != nil || d < 0 || (d > 0 && d < time.Second) || d > time.Duration(keyring.MaxGraceSeconds)*time.Second {
			return fmt.Errorf("invalid -grace duration %q (use 0s or 1s..%ds)", *graceFlag, keyring.MaxGraceSeconds)
		}
		grace = d
		if d == 0 {
			immediate = true
		}
	}

	store, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	prof, err := profile.Resolve(*profName)
	if err != nil {
		return err
	}
	if prof.Name == "symmetric-lockdown" {
		immediate = true
	}
	snap, err := store.LoadSnapshot()
	if err != nil {
		return err
	}
	assets := filterCLIAssets(snap.Assets, *assetFlag, *scopeFlag)
	plan, err := engine.BuildPlanWithOptions(assets, prof, engine.PlanOptions{
		ForceRotateAll: *force,
		Immediate:      immediate,
		TargetAlg:      *algFlag,
		SlotOverrides:  slotOverrides,
	})
	if err != nil {
		return err
	}
	exec := engine.NewExecutor(store, connectors.NewDefaultRegistry())
	rep, err := exec.ExecuteWithOptions(context.Background(), plan, engine.ExecuteOptions{
		Actor:       "cli",
		DryRun:      *dryRun,
		Immediate:   immediate,
		GracePeriod: grace,
	})
	if err != nil {
		return err
	}
	return printJSON(rep)
}

func parseSlotOverrides(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("invalid -slot-alg entry %q (expected slot=algorithm)", pair)
		}
		out[k] = v
	}
	return out, nil
}
