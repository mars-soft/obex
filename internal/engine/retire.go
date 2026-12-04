package engine

import (
	"fmt"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/inventory"
)

type RetireOptions struct {
	Actor              string
	DryRun             bool
	ConfirmReencrypted bool
	Force              bool
	Now                time.Time
}

type RetireItemResult struct {
	AssetID      string   `json:"assetId"`
	AssetName    string   `json:"assetName"`
	Policy       string   `json:"policy"`
	RetiredKeys  []string `json:"retiredKeys,omitempty"`
	RemainingOld int      `json:"remainingOld"`
	Status       string   `json:"status"`
	Detail       string   `json:"detail"`
	Error        string   `json:"error,omitempty"`
}

type RetireReport struct {
	DryRun       bool               `json:"dryRun"`
	Actor        string             `json:"actor"`
	CompletedAt  time.Time          `json:"completedAt"`
	RetiredCount int                `json:"retiredCount"`
	StillInGrace int                `json:"stillInGrace"`
	Failed       int                `json:"failed"`
	Results      []RetireItemResult `json:"results"`
}

func RetireDueAssets(store *inventory.Store, assets []inventory.Asset, opts RetireOptions) (RetireReport, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rep := RetireReport{
		DryRun:  opts.DryRun,
		Actor:   opts.Actor,
		Results: []RetireItemResult{},
	}

	for _, a := range assets {
		if a.Connector != "keyring-file" {
			continue
		}
		path := strings.TrimSpace(a.Metadata["keyringFile"])
		if path == "" {
			continue
		}
		retired, remaining, pol, err := connectors.RetireDueKeyringFile(
			path,
			a.Slot,
			now,
			opts.DryRun,
			opts.ConfirmReencrypted,
			opts.Force,
		)
		if err != nil {
			rep.Failed++
			rep.Results = append(rep.Results, RetireItemResult{
				AssetID:   a.ID,
				AssetName: a.Name,
				Policy:    pol,
				Status:    "failed",
				Error:     err.Error(),
			})
			continue
		}
		rep.RetiredCount += len(retired)
		rep.StillInGrace += remaining
		status := "noop"
		detail := "no expired keys to retire"
		if len(retired) > 0 {
			status = "retired"
			if opts.DryRun {
				detail = fmt.Sprintf("would retire %d key(s): %s", len(retired), strings.Join(retired, ", "))
			} else {
				detail = fmt.Sprintf("retired %d key(s): %s", len(retired), strings.Join(retired, ", "))
				if store != nil {
					_, _ = store.AppendAudit(inventory.AuditEntry{
						Actor:     opts.Actor,
						Action:    "retire",
						AssetID:   a.ID,
						Phase:     "retire-due",
						BeforeAlg: a.CurrentAlg,
						AfterAlg:  a.CurrentAlg,
						BeforeKid: strings.Join(retired, ","),
						AfterKid:  a.KeyID,
						Status:    "ok",
						Detail:    detail,
					})
				}
			}
		} else if remaining > 0 {
			status = "grace"
			if pol == "reencrypt" {
				detail = fmt.Sprintf("%d previous decrypt key(s) held until DB re-encryption sweep (--confirm-reencrypted)", remaining)
			} else {
				detail = fmt.Sprintf("%d previous key(s) still within 1x TTL grace window", remaining)
			}
		}
		rep.Results = append(rep.Results, RetireItemResult{
			AssetID:      a.ID,
			AssetName:    a.Name,
			Policy:       pol,
			RetiredKeys:  retired,
			RemainingOld: remaining,
			Status:       status,
			Detail:       detail,
		})
	}
	rep.CompletedAt = time.Now().UTC()
	return rep, nil
}
