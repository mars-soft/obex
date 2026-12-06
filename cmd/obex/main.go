package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/profile"
	"github.com/mars-soft/obex/internal/remote"
	"github.com/mars-soft/obex/internal/scanner"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	stateDir := os.Getenv("OBEX_STATE_DIR")
	if stateDir == "" {
		home, _ := os.UserHomeDir()
		stateDir = filepath.Join(home, ".obex")
	}

	var err error
	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Println(resolvedVersion())
		return
	case "scan":
		err = cmdScan(stateDir, os.Args[2:])
	case "discover":
		err = cmdDiscover(stateDir, os.Args[2:])
	case "plan":
		err = cmdPlan(stateDir, os.Args[2:])
	case "swap":
		err = cmdSwap(stateDir, os.Args[2:])
	case "retire":
		err = cmdRetire(stateDir, os.Args[2:])
	case "check":
		err = cmdCheck(stateDir, os.Args[2:])
	case "audit":
		err = cmdAudit(stateDir, os.Args[2:])
	case "profiles":
		err = cmdProfiles()
	case "serve":
		err = cmdServe(stateDir, os.Args[2:])
	case "pair":
		err = cmdPair(stateDir, os.Args[2:])
	case "prompt":
		err = cmdPrompt(stateDir, os.Args[2:])
	case "playbook":
		err = cmdPlaybook(stateDir, os.Args[2:])
	case "helper":
		err = cmdHelper(os.Args[2:])
	case "mcp":
		err = cmdMCP(stateDir)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: obex <discover|scan|plan|swap|retire|check|audit|profiles|serve|pair|prompt|playbook|helper|mcp|version> [flags]")
}

func resolvedVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

func cmdDiscover(stateDir string, args []string) error {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	roots := fs.String("roots", "", "comma-separated workspace root directories (defaults to ~/Dev, ~/Projects, ~/src)")
	tlsHosts := fs.String("tls-hosts", "", "comma-separated TLS host[:port] endpoints to inspect for leaf/CA cert and KEX posture")
	jsonOut := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	store, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	assets, sum, err := scanner.AutoDiscover(context.Background(), scanner.DiscoverOptions{
		WorkspaceRoots: splitCSV(*roots),
		TLSHosts:       splitCSV(*tlsHosts),
		IncludeHost:    true,
		IncludeSSH:     true,
		IncludeTailnet: true,
		IncludeBrokers: true,
	})
	if err != nil {
		return err
	}
	snap, err := store.ReplaceAll(assets)
	if err != nil {
		return err
	}
	_, _ = store.AppendAudit(inventory.AuditEntry{
		Actor: "cli", Action: "discover", Status: "ok",
		Detail: fmt.Sprintf("repos=%d hosts=%d vaults=%d assets=%d", sum.ReposScanned, sum.HostsFound, sum.VaultsFound, len(assets)),
	})
	if *jsonOut {
		return printJSON(map[string]any{"summary": sum, "total": len(snap.Assets)})
	}
	fmt.Printf("discovered %d assets across %d repos, %d hosts, %d vaults (%d total)\n",
		sum.AssetsFound, sum.ReposScanned, sum.HostsFound, sum.VaultsFound, len(snap.Assets))
	return nil
}

func cmdScan(stateDir string, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	repoList := fs.String("repos", "", "comma-separated repo paths to scan")
	fleetList := fs.String("fleet", "", "comma-separated fleet-shape.json paths to import")
	tlsList := fs.String("tls-hosts", "", "comma-separated TLS host[:port] endpoints to inspect")
	host := fs.Bool("host", true, "scan local host SSH/GPG/Tailscale posture")
	jsonOut := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	store, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	var assets []inventory.Asset
	if *host {
		ha, err := scanner.ScanLocalHost()
		if err != nil {
			return err
		}
		assets = append(assets, ha...)
	}
	for _, r := range splitCSV(*repoList) {
		ra, err := scanner.ScanRepo(r)
		if err != nil {
			return err
		}
		assets = append(assets, ra...)
	}
	for _, f := range splitCSV(*fleetList) {
		fa, err := scanner.ImportFleetShape(f)
		if err != nil {
			return err
		}
		assets = append(assets, fa...)
	}
	if hosts := splitCSV(*tlsList); len(hosts) > 0 {
		assets = append(assets, scanner.ProbeTLSHosts(context.Background(), hosts, time.Now().UTC())...)
	}
	snap, err := store.UpsertAssets(assets)
	if err != nil {
		return err
	}
	_, _ = store.AppendAudit(inventory.AuditEntry{
		Actor: "cli", Action: "scan", Status: "ok",
		Detail: fmt.Sprintf("discovered %d assets (total %d)", len(assets), len(snap.Assets)),
	})
	if *jsonOut {
		return printJSON(snap)
	}
	fmt.Printf("scanned %d assets (%d total in inventory)\n", len(assets), len(snap.Assets))
	return nil
}

func filterCLIAssets(assets []inventory.Asset, assetCSV, scopeCSV string) []inventory.Asset {
	if strings.TrimSpace(assetCSV) == "" && strings.TrimSpace(scopeCSV) == "" {
		return assets
	}
	idSet := map[string]bool{}
	for _, s := range strings.Split(assetCSV, ",") {
		if s = strings.TrimSpace(s); s != "" {
			idSet[s] = true
		}
	}
	var scopes []string
	for _, s := range strings.Split(scopeCSV, ",") {
		if s = strings.TrimSpace(s); s != "" {
			scopes = append(scopes, s)
		}
	}
	var out []inventory.Asset
	for _, a := range assets {
		if idSet[a.ID] {
			out = append(out, a)
			continue
		}
		for _, sc := range scopes {
			if a.Scope == sc || (strings.HasSuffix(sc, ":") && strings.HasPrefix(a.Scope, sc)) {
				out = append(out, a)
				break
			}
		}
	}
	return out
}

func cmdCheck(stateDir string, args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	profName := fs.String("profile", "pq-hybrid-2026", "target crypto profile")
	repoPath := fs.String("repo", ".", "repo path to check")
	jsonOut := fs.Bool("json", true, "emit machine-readable JSON")
	_ = fs.Parse(args)

	prof, err := profile.Resolve(*profName)
	if err != nil {
		return err
	}
	assets, err := scanner.ScanRepo(*repoPath)
	if err != nil {
		return err
	}
	plan := engine.BuildPlan(assets, prof, false)
	if *jsonOut {
		_ = printJSON(plan)
	}
	if len(plan.Actions) > 0 {
		return fmt.Errorf("%d non-compliant cryptographic assets found for profile %s", len(plan.Actions), prof.Name)
	}
	return nil
}

func cmdPrompt(stateDir string, args []string) error {
	fs := flag.NewFlagSet("prompt", flag.ExitOnError)
	profName := fs.String("profile", "pq-hybrid-2026", "target crypto profile")
	copyClip := fs.Bool("copy", false, "also copy migration brief to host clipboard")
	_ = fs.Parse(args)

	prof, err := profile.Resolve(*profName)
	if err != nil {
		return err
	}
	store, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	snap, err := store.LoadSnapshot()
	if err != nil {
		return err
	}
	text, briefPath, _, err := remote.BuildAgentPrompt(snap.Assets, prof, stateDir)
	if err != nil {
		return err
	}
	fmt.Print(text)
	if *copyClip {
		if remote.CopyToHostClipboard(context.Background(), text) {
			fmt.Fprintf(os.Stderr, "\nSaved to %s and copied to clipboard.\n", briefPath)
		} else {
			fmt.Fprintf(os.Stderr, "\nSaved to %s.\n", briefPath)
		}
	}
	return nil
}

func cmdAudit(stateDir string, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	limit := fs.Int("limit", 50, "max entries")
	_ = fs.Parse(args)

	store, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	if err := store.VerifyAuditChain(); err != nil {
		return err
	}
	entries, err := store.ReadAudit(*limit)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"verified": true, "entries": entries})
}

func cmdProfiles() error {
	return printJSON(profile.BuiltinProfiles())
}

func cmdPair(stateDir string, args []string) error {
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	hostAddr := fs.String("host", "127.0.0.1:9443", "direct tailnet host:port")
	_ = fs.Parse(args)

	host, _, _ := net.SplitHostPort(*hostAddr)
	pinned, err := remote.LoadOrCreatePinnedTLS(stateDir, []string{host, "127.0.0.1"})
	if err != nil {
		return err
	}
	auth, err := remote.OpenDeviceAuth(stateDir)
	if err != nil {
		return err
	}
	uri, _, err := auth.CreateCLIPairingURI(*hostAddr, pinned.SPKIPinHex, 5*time.Minute)
	if err != nil {
		return err
	}
	fmt.Println(uri)
	return nil
}

func cmdServe(stateDir string, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	localAddr := fs.String("local", "off", "opt-in loopback web UI listen address (e.g. 127.0.0.1:8787; disabled by default)")
	remoteAddr := fs.String("remote", "127.0.0.1:9443", "direct tailnet PQ-TLS listen address")
	advertise := fs.String("advertise", "", "tailnet host:port embedded in pairing URIs")
	pairOnStart := fs.Bool("pair", false, "print a 5-minute single-use mobile pairing URI on startup")
	sandboxRepos := fs.String("sandbox-repos", os.Getenv("OBEX_SANDBOX_REPOS"), "comma-separated repo dirs; confines /api/v1/scan strictly to these repos (disables host/broker discovery)")
	_ = fs.Parse(args)

	_ = os.Remove(filepath.Join(stateDir, "local-ui.token"))

	store, err := inventory.Open(stateDir)
	if err != nil {
		return err
	}
	auth, err := remote.OpenDeviceAuth(stateDir)
	if err != nil {
		return err
	}
	adv := *advertise
	if adv == "" {
		adv = *remoteAddr
	}
	advHost, _, _ := net.SplitHostPort(adv)
	pinned, err := remote.LoadOrCreatePinnedTLS(stateDir, []string{advHost, "127.0.0.1"})
	if err != nil {
		return err
	}

	srv := remote.NewServer(store, auth, connectors.NewDefaultRegistry(), adv, pinned.SPKIPinHex)
	if sb := splitCSV(*sandboxRepos); len(sb) > 0 {
		srv.SetSandboxRepos(sb)
		fmt.Printf("obex sandbox:    %s (host & broker discovery disabled)\n", strings.Join(sb, ", "))
	}
	localFlag := strings.TrimSpace(*localAddr)
	localDisabled := localFlag == "" || strings.EqualFold(localFlag, "off") || strings.EqualFold(localFlag, "none")

	errCh := make(chan error, 2)
	var localHTTP *http.Server
	var localLn net.Listener
	var localTok string
	if !localDisabled {
		validAddr, err := remote.ValidateLoopbackListenAddr(localFlag)
		if err != nil {
			return err
		}
		localFlag = validAddr
		srv.SetLocalBindHost(localFlag)
		localTok, err = srv.EnableLocalAuth()
		if err != nil {
			return err
		}
		localLn, err = net.Listen("tcp", localFlag)
		if err != nil {
			return err
		}
		localHTTP = &http.Server{Addr: localFlag, Handler: srv.LocalHandler(), ReadHeaderTimeout: 10 * time.Second}
	}

	remoteHTTP := &http.Server{Addr: *remoteAddr, Handler: srv.RemoteHandler(), TLSConfig: pinned.Config, ReadHeaderTimeout: 10 * time.Second}
	ln, err := tls.Listen("tcp", *remoteAddr, pinned.Config)
	if err != nil {
		if localLn != nil {
			_ = localLn.Close()
		}
		return err
	}

	if localHTTP != nil {
		go func() {
			fmt.Printf("obex local UI:   http://%s/?token=%s\n", localLn.Addr().String(), localTok)
			if err := localHTTP.Serve(localLn); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
		}()
	} else {
		fmt.Println("obex local UI:   disabled (pass -local 127.0.0.1:8787 to opt in)")
	}

	if *pairOnStart {
		uri, _, err := auth.CreatePairingURI(adv, pinned.SPKIPinHex, 5*time.Minute)
		if err != nil {
			if localLn != nil {
				_ = localLn.Close()
			}
			_ = ln.Close()
			return err
		}
		fmt.Printf("obex pair URI:   %s (valid 5m)\n", uri)
	}

	go func() {
		fmt.Printf("obex direct TLS: https://%s (TLS 1.3 X25519MLKEM768, pin=sha256:%s)\n", *remoteAddr, pinned.SPKIPinHex)
		if err := remoteHTTP.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errCh:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = remote.ShutdownServer(ctx, localHTTP)
		_ = remote.ShutdownServer(ctx, remoteHTTP)
		return err
	case <-sigCh:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = remote.ShutdownServer(ctx, localHTTP)
		_ = remote.ShutdownServer(ctx, remoteHTTP)
		return nil
	}
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
