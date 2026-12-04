package main

import (
	"flag"
	"fmt"

	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
)

func cmdRetire(stateDir string, args []string) error {
	fs := flag.NewFlagSet("retire", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "preview which expired keys would be removed without mutating")
	confirmReencrypted := fs.Bool("confirm-reencrypted", false, "confirm database ciphertext re-encryption sweep finished before pruning AEAD keys")
	force := fs.Bool("force", false, "immediately prune all non-active keys regardless of TTL or re-encryption status")
	assetFlag := fs.String("asset", "", "comma-separated asset IDs to target")
	scopeFlag := fs.String("scope", "", "comma-separated scopes or prefixes (e.g. repo:app)")
	_ = fs.Parse(args)

	store, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	snap, err := store.LoadSnapshot()
	if err != nil {
		return err
	}
	assets := filterCLIAssets(snap.Assets, *assetFlag, *scopeFlag)
	rep, err := engine.RetireDueAssets(store, assets, engine.RetireOptions{
		Actor:              "cli",
		DryRun:             *dryRun,
		ConfirmReencrypted: *confirmReencrypted,
		Force:              *force,
	})
	if err != nil {
		return err
	}
	if err := printJSON(rep); err != nil {
		return err
	}
	if rep.Failed > 0 {
		return fmt.Errorf("%d asset(s) failed during retire", rep.Failed)
	}
	return nil
}
