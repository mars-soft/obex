package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/mcp"
	"github.com/mars-soft/obex/internal/playbook"
)

func cmdMCP(stateDir string) error {
	invStore, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	pbStore, err := playbook.OpenStore(stateDir)
	if err != nil {
		return err
	}
	return mcp.NewServer(invStore, pbStore).ServeStdio(context.Background(), os.Stdin, os.Stdout)
}

func cmdPlaybook(stateDir string, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: obex playbook <list|providers|starter|scaffold|audit|validate|save|approve|delete> [args]")
	}
	ps, err := playbook.OpenStore(stateDir)
	if err != nil {
		return err
	}
	invStore, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		list, err := ps.List()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("No break-glass playbooks saved yet.")
			return nil
		}
		for _, pb := range list {
			state := "DRAFT"
			if pb.IsApproved() {
				state = "ARMED"
			}
			sha, _ := pb.CanonicalSHA256()
			fmt.Printf("%-8s %-26s %-14s %-15s steps=%d sha=%s\n", state, pb.ID, pb.Scenario, pb.Tier, len(pb.Steps), sha[:12])
		}
		return nil

	case "providers":
		b, _ := json.MarshalIndent(map[string]any{
			"providers": playbook.Catalog(),
			"starters":  playbook.StarterCatalog(),
		}, "", "  ")
		fmt.Println(string(b))
		return nil

	case "starter":
		if len(args) < 2 {
			return errors.New("usage: obex playbook starter <template> [key=val ...]")
		}
		params := map[string]string{}
		for _, kv := range args[2:] {
			if k, v, ok := strings.Cut(kv, "="); ok {
				params[k] = v
			}
		}
		pb, err := playbook.BuildStarterPlaybook(args[1], params)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(pb, "", "  ")
		fmt.Println(string(b))
		return nil

	case "scaffold":
		fs := flag.NewFlagSet("scaffold", flag.ExitOnError)
		write := fs.Bool("write", false, "save scaffolded playbooks as drafts")
		jsonOut := fs.Bool("json", false, "output full JSON")
		_ = fs.Parse(args[1:])
		snap, err := invStore.LoadSnapshot()
		if err != nil {
			return err
		}
		sc := playbook.ScaffoldFromInventory(snap.Assets)
		if *write {
			for _, pb := range sc.Playbooks {
				if _, err := ps.SaveDraft(pb); err != nil && !errors.Is(err, playbook.ErrAlreadyApproved) {
					fmt.Fprintf(os.Stderr, "warn: failed to save %s: %v\n", pb.ID, err)
				}
			}
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(sc, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		fmt.Printf("scaffolded %d playbooks (%d warnings, %d remaining gaps)\n", len(sc.Playbooks), len(sc.Warnings), len(sc.Gaps))
		for _, pb := range sc.Playbooks {
			fmt.Printf("  %-28s %-14s steps=%d\n", pb.ID, pb.Scenario, len(pb.Steps))
		}
		for _, w := range sc.Warnings {
			fmt.Printf("  WARN: %s\n", w)
		}
		for _, g := range sc.Gaps {
			fmt.Printf("  GAP:  %s (%s) — %s\n", g.Name, g.Issuer, g.Reason)
		}
		return nil

	case "audit":
		snap, err := invStore.LoadSnapshot()
		if err != nil {
			return err
		}
		list, err := ps.List()
		if err != nil {
			return err
		}
		cov := playbook.AuditCoverage(list, snap.Assets)
		b, _ := json.MarshalIndent(cov, "", "  ")
		fmt.Println(string(b))
		return nil

	case "validate":
		if len(args) < 2 {
			return errors.New("usage: obex playbook validate <file.json>")
		}
		pb, err := readPlaybookFile(args[1])
		if err != nil {
			return err
		}
		snap, _ := invStore.LoadSnapshot()
		rep := playbook.ValidateWithInventory(pb, snap.Assets)
		for _, w := range rep.Warnings {
			fmt.Fprintln(os.Stderr, "  WARN:", w)
		}
		if !rep.Valid {
			for _, e := range rep.Errors {
				fmt.Fprintln(os.Stderr, "  ERR: ", e)
			}
			return fmt.Errorf("%d validation error(s)", len(rep.Errors))
		}
		fmt.Printf("valid: %s (%d steps, %d warnings, sha256=%s)\n", pb.ID, len(pb.Steps), len(rep.Warnings), rep.CanonicalSHA256)
		return nil

	case "save":
		if len(args) < 2 {
			return errors.New("usage: obex playbook save <file.json>")
		}
		pb, err := readPlaybookFile(args[1])
		if err != nil {
			return err
		}
		saved, err := ps.Save(pb)
		if err != nil {
			return err
		}
		sha, _ := saved.CanonicalSHA256()
		fmt.Printf("saved draft %s (sha256=%s). Approve with: obex playbook approve %s\n", saved.ID, sha[:12], saved.ID)
		return nil

	case "approve":
		fs := flag.NewFlagSet("approve", flag.ExitOnError)
		_ = fs.Parse(args[1:])
		if fs.NArg() < 1 {
			return errors.New("usage: obex playbook approve <id>")
		}
		ttyIn := os.Stdin
		var openedTTY *os.File
		if f, err := os.Open("/dev/tty"); err == nil {
			openedTTY = f
			ttyIn = f
		}
		if openedTTY != nil {
			defer openedTTY.Close()
		}
		if fi, err := ttyIn.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
			return errors.New("obex playbook approve requires an interactive TTY (or approve via biometric prompt on the Obex mobile app)")
		}
		id := fs.Arg(0)
		draft, err := ps.Get(id)
		if err != nil {
			return err
		}
		sha, err := draft.CanonicalSHA256()
		if err != nil {
			return err
		}
		fmt.Printf("Playbook: %s (%s, %d steps)\nSHA-256:  %s\n", sanitizeTTY(draft.Name), sanitizeTTY(string(draft.Tier)), len(draft.Steps), sha)
		if len(draft.Vars) > 0 {
			fmt.Println("Vars:")
			varKeys := make([]string, 0, len(draft.Vars))
			for k := range draft.Vars {
				varKeys = append(varKeys, k)
			}
			sort.Strings(varKeys)
			for _, k := range varKeys {
				fmt.Printf("  %s = %s\n", sanitizeTTY(k), sanitizeTTY(draft.Vars[k]))
			}
		}
		for i, st := range draft.Steps {
			fmt.Printf("  %d. [%s] %s %s\n", i+1, sanitizeTTY(st.Provider), sanitizeTTY(st.Method), sanitizeTTY(st.URL))
			if st.CredentialRef != "" {
				fmt.Printf("     credentialRef: %s\n", sanitizeTTY(st.CredentialRef))
			}
			if st.AWSService != "" || st.AWSRegion != "" {
				fmt.Printf("     aws: service=%s region=%s\n", sanitizeTTY(st.AWSService), sanitizeTTY(st.AWSRegion))
			}
			if len(st.Headers) > 0 {
				hKeys := make([]string, 0, len(st.Headers))
				for hk := range st.Headers {
					hKeys = append(hKeys, hk)
				}
				sort.Strings(hKeys)
				for _, hk := range hKeys {
					fmt.Printf("     header: %s: %s\n", sanitizeTTY(hk), sanitizeTTY(st.Headers[hk]))
				}
			}
			if st.Body != "" {
				fmt.Printf("     body: %s\n", sanitizeTTY(st.Body))
			}
			if st.DryRunURL != "" {
				fmt.Printf("     dryRun: %s %s\n", sanitizeTTY(st.DryRunMethod), sanitizeTTY(st.DryRunURL))
			}
			if len(st.Command) > 0 {
				quoted := make([]string, len(st.Command))
				for ci, arg := range st.Command {
					quoted[ci] = strconv.Quote(arg)
				}
				fmt.Printf("     cmd: %s\n", strings.Join(quoted, " "))
			}
		}
		fmt.Printf("Type 'approve %s' to arm: ", sanitizeTTY(id))
		line, _ := bufio.NewReader(ttyIn).ReadString('\n')
		if strings.TrimSpace(line) != "approve "+id {
			return errors.New("approval cancelled")
		}
		pb, err := ps.ApproveExpected(id, sha)
		if err != nil {
			return err
		}
		fmt.Printf("armed %s (sha256=%s)\n", pb.ID, pb.ApprovedSHA256)
		return nil

	case "delete":
		if len(args) < 2 {
			return errors.New("usage: obex playbook delete <id>")
		}
		return ps.Delete(args[1])

	default:
		return fmt.Errorf("unknown playbook subcommand %q", args[0])
	}
}

func sanitizeTTY(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(' ')
		} else if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			fmt.Fprintf(&b, "\\x%02x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func readPlaybookFile(path string) (playbook.Playbook, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return playbook.Playbook{}, err
	}
	var pb playbook.Playbook
	if err := json.Unmarshal(raw, &pb); err != nil {
		return playbook.Playbook{}, err
	}
	return pb, nil
}
