package engine

import (
	"context"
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
	AssetID         string   `json:"assetId"`
	AssetName       string   `json:"assetName"`
	Policy          string   `json:"policy"`
	RetiredKeys     []string `json:"retiredKeys,omitempty"`
	RemainingOld    int      `json:"remainingOld"`
	MissingDeadline int      `json:"missingDeadline,omitempty"`
	Status          string   `json:"status"`
	Detail          string   `json:"detail"`
	Error           string   `json:"error,omitempty"`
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
	var updatedAssets []inventory.Asset

	for _, a := range assets {
		var outcome connectors.RetireOutcome
		var err error
		switch a.Connector {
		case "keyring-file":
			path := strings.TrimSpace(a.Metadata["keyringFile"])
			if path == "" {
				continue
			}
			outcome, err = connectors.RetireDueKeyringFile(
				path,
				a.Slot,
				now,
				opts.DryRun,
				opts.ConfirmReencrypted,
				opts.Force,
			)
		case "doppler":
			outcome, err = connectors.RetireDueDoppler(
				context.Background(),
				a,
				now,
				opts.DryRun,
				opts.ConfirmReencrypted,
				opts.Force,
			)
		default:
			continue
		}

		if err != nil {
			rep.Failed++
			if !opts.DryRun && store != nil {
				if _, aerr := store.AppendAudit(inventory.AuditEntry{
					Actor:     opts.Actor,
					Action:    "retire",
					AssetID:   a.ID,
					Phase:     "retire-due",
					BeforeAlg: a.CurrentAlg,
					AfterAlg:  a.CurrentAlg,
					AfterKid:  a.KeyID,
					Status:    "error",
					Detail:    err.Error(),
				}); aerr != nil {
					return rep, aerr
				}
			}
			rep.Results = append(rep.Results, RetireItemResult{
				AssetID:   a.ID,
				AssetName: a.Name,
				Policy:    outcome.Policy,
				Status:    "failed",
				Error:     err.Error(),
			})
			continue
		}

		rep.RetiredCount += len(outcome.Retired)
		rep.StillInGrace += outcome.Remaining
		status := "noop"
		detail := "no expired keys to retire"
		activeKid := outcome.ActiveKid
		if activeKid == "" {
			activeKid = a.KeyID
		}
		if len(outcome.Retired) > 0 {
			status = "retired"
			if opts.DryRun {
				detail = fmt.Sprintf("would retire %d key(s): %s", len(outcome.Retired), strings.Join(outcome.Retired, ", "))
			} else {
				detail = fmt.Sprintf("retired %d key(s): %s", len(outcome.Retired), strings.Join(outcome.Retired, ", "))
				if store != nil {
					if _, aerr := store.AppendAudit(inventory.AuditEntry{
						Actor:     opts.Actor,
						Action:    "retire",
						AssetID:   a.ID,
						Phase:     "retire-due",
						BeforeAlg: a.CurrentAlg,
						AfterAlg:  a.CurrentAlg,
						BeforeKid: strings.Join(outcome.Retired, ","),
						AfterKid:  activeKid,
						Status:    "ok",
						Detail:    detail,
					}); aerr != nil {
						return rep, aerr
					}
				}
				u := a
				if activeKid != "" {
					u.KeyID = activeKid
				}
				u.Metadata = cloneAndMergeMetadata(a.Metadata, map[string]string{
					"activeKid":     activeKid,
					"retiringCount": fmt.Sprintf("%d", outcome.Remaining),
					"retireAfter":   outcome.EarliestRetireAfter,
				})
				updatedAssets = append(updatedAssets, u)
			}
		} else if outcome.MissingDeadline > 0 {
			status = "warning"
			detail = fmt.Sprintf("%d non-active key(s) missing valid retireAfter timestamp (use --force to prune)", outcome.MissingDeadline)
		} else if outcome.Remaining > 0 {
			status = "grace"
			if outcome.Policy == "reencrypt" {
				detail = fmt.Sprintf("%d previous decrypt key(s) held until DB re-encryption sweep (--confirm-reencrypted)", outcome.Remaining)
			} else {
				detail = fmt.Sprintf("%d previous key(s) still within 1x TTL grace window", outcome.Remaining)
			}
		}
		rep.Results = append(rep.Results, RetireItemResult{
			AssetID:         a.ID,
			AssetName:       a.Name,
			Policy:          outcome.Policy,
			RetiredKeys:     outcome.Retired,
			RemainingOld:    outcome.Remaining,
			MissingDeadline: outcome.MissingDeadline,
			Status:          status,
			Detail:          detail,
		})
	}
	if !opts.DryRun && store != nil && len(updatedAssets) > 0 {
		if _, err := store.UpsertAssets(updatedAssets); err != nil {
			return rep, err
		}
	}
	rep.CompletedAt = time.Now().UTC()
	return rep, nil
}
