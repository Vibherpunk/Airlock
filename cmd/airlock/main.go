package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Vibherpunk/airlock/internal/audit"
	"github.com/Vibherpunk/airlock/internal/config"
	"github.com/Vibherpunk/airlock/internal/detector"
	"github.com/Vibherpunk/airlock/internal/proxy"
	"github.com/Vibherpunk/airlock/internal/table"
	"github.com/Vibherpunk/airlock/internal/vault"
)

const Version = "0.3.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "ui":
		err = cmdUI(args)
	case "init":
		err = cmdInit(args)
	case "scan":
		err = cmdScan(args)
	case "sanitize-table":
		err = cmdSanitizeTable(args)
	case "vault":
		err = cmdVault(args)
	case "env":
		err = cmdEnv(args)
	case "wrap":
		err = cmdWrap(args)
	case "doctor":
		err = cmdDoctor(args)
	case "version", "-v", "--version":
		fmt.Printf("airlock %s\n", Version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`airlock — fail-closed local egress gate for Amuse/Muse, Goose, and Hermes

Usage:
  airlock serve [--config path]              Start the local fail-closed proxy daemon
  airlock ui    [--config path]              Open the local Airlock control GUI in Brave Browser
  airlock init  [--config path] [--force]    Write default policy.json (0600)
  airlock scan  [--config path] [file|-]     Test the detector on stdin or a file (exit 2 on findings)
  airlock sanitize-table --in f.csv --out o.csv [--pseudo c1,c2] [--scale c3] [--normalize-100] [--drop c4] [--map m.json]
  airlock vault <stage|resolve|purge> [...]  Stage, locally resolve, or purge encrypted vault handles
  airlock env   [--workflow coding] [--config path] <goose|hermes|amuse|muse>
  airlock wrap  [--workflow coding] [--config path] <goose|hermes|amuse|muse> -- <cmd...>
  airlock doctor [--config path]             Check gate health, local oMLX model, exposed bridges, and OS firewall posture
  airlock version`)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to policy.json")
	_ = fs.Parse(args)

	p, err := config.Load(*cfgPath, *cfgPath != "")
	if err != nil {
		return err
	}
	resolvedPath := *cfgPath
	if resolvedPath == "" {
		resolvedPath = config.DefaultPath()
	}
	auditor, err := audit.NewLogger(p.AuditLogPath)
	if err != nil {
		return fmt.Errorf("init audit log: %w", err)
	}
	srv, err := proxy.NewServerWithPath(p, resolvedPath, auditor)
	if err != nil {
		return err
	}
	defer srv.Close()

	httpSrv := &http.Server{
		Addr:              p.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}
	fmt.Fprintf(os.Stderr, "airlock %s listening on http://%s (UI: http://%s/ui, local backend: %s, default workflow: %s)\n",
		Version, p.ListenAddr, p.ListenAddr, p.Local.BaseURL, p.DefaultWorkflow)

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-sigCtx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return nil
	}
}

func cmdUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to policy.json")
	_ = fs.Parse(args)

	p, err := config.Load(*cfgPath, *cfgPath != "")
	if err != nil {
		return err
	}
	uiURL := "http://" + p.ListenAddr + "/ui"
	fmt.Println(uiURL)
	if err := exec.Command("open", "-a", "Brave Browser", uiURL).Start(); err != nil {
		return fmt.Errorf("open Brave Browser (%s): %w", uiURL, err)
	}
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to write policy.json")
	force := fs.Bool("force", false, "overwrite existing policy.json")
	_ = fs.Parse(args)

	target := *cfgPath
	if target == "" {
		home, _ := os.UserHomeDir()
		target = filepath.Join(home, ".config", "airlock", "policy.json")
	}
	if _, err := os.Stat(target); err == nil && !*force {
		return fmt.Errorf("%s already exists (use --force to overwrite)", target)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(config.DefaultPolicy(), "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(target, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(target, 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %s (mode 0600)\n", target)
	return nil
}

func cmdScan(args []string) error {
	// Support flags either before or after the filename (e.g. `airlock scan file.txt --config p.json`).
	var cfgPath, fileArg string
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" && i+1 < len(args) {
			cfgPath = args[i+1]
			i++
		} else if strings.HasPrefix(args[i], "--config=") {
			cfgPath = strings.TrimPrefix(args[i], "--config=")
		} else if !strings.HasPrefix(args[i], "-") || args[i] == "-" {
			fileArg = args[i]
		}
	}

	p, err := config.Load(cfgPath, cfgPath != "")
	if err != nil {
		return err
	}
	var data []byte
	if fileArg == "" || fileArg == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(fileArg)
	}
	if err != nil {
		return err
	}

	eng := detector.NewEngine(p.CustomEntities, p.SensitivePaths)
	findings := eng.Scan(string(data))
	counts := map[string]int{}
	cats := map[string]int{}
	for _, f := range findings {
		counts[f.RuleID]++
		cats[f.Category]++
	}
	out, _ := json.MarshalIndent(map[string]any{
		"total_findings": len(findings),
		"categories":     cats,
		"rules":          counts,
	}, "", "  ")
	fmt.Println(string(out))
	if len(findings) > 0 {
		os.Exit(2)
	}
	return nil
}

func cmdSanitizeTable(args []string) error {
	fs := flag.NewFlagSet("sanitize-table", flag.ExitOnError)
	inPath := fs.String("in", "", "input CSV file")
	outPath := fs.String("out", "", "output sanitized CSV file")
	pseudo := fs.String("pseudo", "", "comma-separated column names to pseudonymize")
	scale := fs.String("scale", "", "comma-separated numeric column names to scale")
	norm100 := fs.Bool("normalize-100", false, "normalize scaled columns to base-100 index (one-way)")
	drop := fs.String("drop", "", "comma-separated column names to drop completely")
	mapOut := fs.String("map", "", "optional 0600 JSON path for offline reverse mapping")
	_ = fs.Parse(args)

	if *inPath == "" || *outPath == "" {
		return fmt.Errorf("--in and --out are required")
	}
	inF, err := os.Open(*inPath)
	if err != nil {
		return err
	}
	defer inF.Close()

	// Write atomically via a 0600 temp file in the destination directory so `--in == --out`
	// never destroys the source file and errors never leave a truncated 0-byte output.
	outDir := filepath.Dir(*outPath)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	tmpF, err := os.CreateTemp(outDir, ".airlock-table-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpF.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpF.Chmod(0o600); err != nil {
		_ = tmpF.Close()
		return err
	}

	_, err = table.SanitizeCSV(inF, tmpF, table.Options{
		PseudonymizeCols: splitCSV(*pseudo),
		IndexScaleCols:   splitCSV(*scale),
		NormalizeBase100: *norm100,
		DropCols:         splitCSV(*drop),
		MapOutPath:       *mapOut,
	})
	if err != nil {
		_ = tmpF.Close()
		return err
	}
	if err := tmpF.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, *outPath); err != nil {
		return err
	}
	cleanup = false
	fmt.Printf("sanitized %s -> %s (mode 0600)\n", *inPath, *outPath)
	return nil
}

func parseHarnessFlags(args []string) (harness, workflow, cfgPath, listen string, cmdArgs []string, err error) {
	workflow = "coding"
	var preDash, postDash []string
	foundDash := false
	for i, a := range args {
		if a == "--" {
			preDash = args[:i]
			postDash = args[i+1:]
			foundDash = true
			break
		}
	}
	if !foundDash {
		preDash = args
	}

	var positional []string
	for i := 0; i < len(preDash); i++ {
		a := preDash[i]
		switch {
		case a == "--workflow" && i+1 < len(preDash):
			workflow = preDash[i+1]
			i++
		case strings.HasPrefix(a, "--workflow="):
			workflow = strings.TrimPrefix(a, "--workflow=")
		case a == "--config" && i+1 < len(preDash):
			cfgPath = preDash[i+1]
			i++
		case strings.HasPrefix(a, "--config="):
			cfgPath = strings.TrimPrefix(a, "--config=")
		case a == "--listen" && i+1 < len(preDash):
			listen = preDash[i+1]
			i++
		case strings.HasPrefix(a, "--listen="):
			listen = strings.TrimPrefix(a, "--listen=")
		case strings.HasPrefix(a, "-"):
			return "", "", "", "", nil, fmt.Errorf("unknown flag %q", a)
		default:
			positional = append(positional, a)
		}
	}
	if len(positional) == 0 {
		return "", "", "", "", nil, fmt.Errorf("missing harness (expected goose, hermes, amuse, or muse)")
	}
	harness = strings.ToLower(positional[0])
	return harness, strings.ToLower(workflow), cfgPath, listen, postDash, nil
}

func cmdEnv(args []string) error {
	harness, workflow, cfgPath, listen, _, err := parseHarnessFlags(args)
	if err != nil {
		return err
	}
	p, err := config.Load(cfgPath, cfgPath != "")
	if err != nil {
		return err
	}
	wf, ok := p.Workflows[workflow]
	if !ok {
		return fmt.Errorf("unknown workflow %q in policy", workflow)
	}
	if listen == "" {
		listen = p.ListenAddr
	}
	overrides, unsetKeys, err := buildHarnessEnv(harness, workflow, wf.Mode, listen)
	if err != nil {
		return err
	}
	for _, k := range unsetKeys {
		fmt.Printf("unset %s\n", k)
	}
	for _, kv := range overrides {
		k, v, _ := strings.Cut(kv, "=")
		fmt.Printf("export %s='%s'\n", k, strings.ReplaceAll(v, "'", "'\"'\"'"))
	}
	return nil
}

func cmdWrap(args []string) error {
	harness, workflow, cfgPath, listen, cmdArgs, err := parseHarnessFlags(args)
	if err != nil {
		return err
	}
	if len(cmdArgs) == 0 {
		return fmt.Errorf("missing command after -- (usage: airlock wrap <harness> --workflow <wf> -- <cmd...>)")
	}
	p, err := config.Load(cfgPath, cfgPath != "")
	if err != nil {
		return err
	}
	wf, ok := p.Workflows[workflow]
	if !ok {
		return fmt.Errorf("unknown workflow %q in policy", workflow)
	}
	if listen == "" {
		listen = p.ListenAddr
	}
	overrides, unsetKeys, err := buildHarnessEnv(harness, workflow, wf.Mode, listen)
	if err != nil {
		return err
	}
	if harness == "muse" && filepath.Base(cmdArgs[0]) == "muse" {
		contributor, _ := museContributorEnabled(museSettingsPath())
		wrapped, err := buildMuseWrapArgs(cmdArgs, workflow, wf.Mode, listen, contributor)
		if err != nil {
			return err
		}
		if contributor {
			fmt.Fprintf(os.Stderr, "airlock: WARNING muse settings have contributor_mode_enabled=true; forcing --contributor-mode off and routing the Meta provider through Airlock for this run (content that still reaches Meta under contributor mode elsewhere remains training-eligible)\n")
		}
		cmdArgs = wrapped
	}
	bin, err := exec.LookPath(cmdArgs[0])
	if err != nil {
		return err
	}
	env := mergeEnvReplacing(os.Environ(), overrides, unsetKeys)
	return syscall.Exec(bin, cmdArgs, env)
}

// museSettingsPath returns the Muse settings file read for fail-closed checks.
func museSettingsPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "muse", "settings.json")
}

// museContributorEnabled reports whether contributor_mode_enabled is true in the
// Muse settings file. A missing or unreadable file reports false: the per-run
// --contributor-mode off injected by wrap is the fail-closed backstop.
func museContributorEnabled(path string) (bool, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, false
	}
	var s struct {
		ContributorModeEnabled *bool `json:"contributor_mode_enabled"`
	}
	if err := json.Unmarshal(data, &s); err != nil || s.ContributorModeEnabled == nil {
		return false, false
	}
	return *s.ContributorModeEnabled, true
}

// hermesConfigCandidates lists where a Hermes config may live on this host:
// a plain ~/.hermes install, or Murmur's bundled Hermes on an Umbrel Dell,
// whose data dir is bind-mounted into the hermes container.
func hermesConfigCandidates(home string) []string {
	return []string{
		filepath.Join(home, ".hermes", "config.yaml"),
		filepath.Join(home, "umbrel", "app-data", "murmur", "data", "hermes", "config.yaml"),
	}
}

// directRelayBaseURLs returns base_url values in a Hermes config that point
// straight at the CLIProxyAPI relay port or the Meta API instead of through
// the Airlock gate on listenAddr. Only the URL text is returned, never any
// key material that may sit beside it in the same file.
func directRelayBaseURLs(path string, listenAddr string) ([]string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	gate := "http://" + listenAddr
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "base_url:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(trimmed, "base_url:"))
		value = strings.Trim(value, "\"'")
		if value == "" || strings.HasPrefix(value, gate) {
			continue
		}
		if strings.Contains(value, ":8317/") || strings.HasSuffix(value, ":8317") || strings.Contains(value, "api.meta.ai") {
			out = append(out, value)
		}
	}
	return out, true
}

func museGateBaseURL(workflow string, mode config.Mode, listen string) string {
	provider := "cliproxy"
	if mode == config.ModeLocalOnly {
		provider = "local"
	}
	return fmt.Sprintf("http://%s/h/muse/w/%s/%s", listen, workflow, provider)
}

// buildMuseWrapArgs fails closed on a Muse invocation that would reach Meta
// unproxied or with contributor mode on, and otherwise injects the Airlock
// Meta base-url route plus a per-run contributor-mode off. Muse has no Meta
// base-url env var; --base-url is the CLI's own override for its Meta provider.
func buildMuseWrapArgs(cmdArgs []string, workflow string, mode config.Mode, listen string, contributorEnabled bool) ([]string, error) {
	gate := museGateBaseURL(workflow, mode, listen)
	out := append([]string{}, cmdArgs...)
	hasBaseURL, hasContributor := false, false
	for i := 0; i < len(cmdArgs); i++ {
		a := cmdArgs[i]
		val := ""
		if strings.HasPrefix(a, "--contributor-mode=") || strings.HasPrefix(a, "--base-url=") {
			_, val, _ = strings.Cut(a, "=")
		} else if (a == "--contributor-mode" || a == "--base-url") && i+1 < len(cmdArgs) {
			val = cmdArgs[i+1]
		} else {
			continue
		}
		if strings.HasPrefix(a, "--contributor-mode") {
			hasContributor = true
			if strings.EqualFold(val, "on") || strings.EqualFold(val, "true") {
				return nil, fmt.Errorf("refusing to wrap muse with --contributor-mode on: contributor traffic is training-eligible at Meta (fail-closed); rerun without it so Airlock can force it off")
			}
		}
		if strings.HasPrefix(a, "--base-url") {
			hasBaseURL = true
			if val != gate {
				return nil, fmt.Errorf("refusing to wrap muse with --base-url %q: it bypasses Airlock (expected the gate route %q; fail-closed)", val, gate)
			}
		}
	}
	_ = contributorEnabled // settings state only changes the caller's warning; injection is unconditional
	if !hasBaseURL {
		out = append(out, "--base-url", gate)
	}
	if !hasContributor {
		out = append(out, "--contributor-mode", "off")
	}
	return out, nil
}

// mergeEnvReplacing removes any pre-existing entries whose key is in overrides or unsetKeys
// BEFORE appending overrides, because macOS/POSIX getenv() returns the FIRST matching entry in envp.
func mergeEnvReplacing(base []string, overrides []string, unsetKeys []string) []string {
	dropKeys := map[string]bool{}
	for _, k := range unsetKeys {
		dropKeys[k] = true
	}
	for _, kv := range overrides {
		if k, _, ok := strings.Cut(kv, "="); ok {
			dropKeys[k] = true
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok && dropKeys[k] {
			continue
		}
		out = append(out, kv)
	}
	return append(out, overrides...)
}

func buildHarnessEnv(harness, workflow string, mode config.Mode, listen string) ([]string, []string, error) {
	base := fmt.Sprintf("http://%s/h/%s/w/%s", listen, harness, workflow)
	switch harness {
	case "goose":
		if mode == config.ModeLocalOnly {
			// On local_only workflows, point Goose's OpenAI-compatible hosts at local oMLX via Airlock
			// and unset cloud-only sibling host variables so parent shell exports cannot leak.
			return []string{
					fmt.Sprintf("OPENROUTER_HOST=%s/local", base),
					fmt.Sprintf("OPENAI_HOST=%s/local", base),
					"OPENAI_BASE_PATH=v1/chat/completions",
				}, []string{
					"ANTHROPIC_HOST",
					"GOOGLE_HOST",
					"OPENAI_BASE_URL",
					"ANTHROPIC_BASE_URL",
				}, nil
		}
		return []string{
			fmt.Sprintf("OPENROUTER_HOST=%s/openrouter", base),
			fmt.Sprintf("OPENAI_HOST=%s/openai", base),
			fmt.Sprintf("ANTHROPIC_HOST=%s/anthropic", base),
			fmt.Sprintf("GOOGLE_HOST=%s/gemini", base),
		}, nil, nil

	case "hermes":
		if mode == config.ModeLocalOnly {
			return []string{
					fmt.Sprintf("CUSTOM_BASE_URL=%s/local/v1", base),
					fmt.Sprintf("OPENAI_BASE_URL=%s/local/v1", base),
					fmt.Sprintf("OPENROUTER_BASE_URL=%s/local/v1", base),
				}, []string{
					"OPENCODE_GO_BASE_URL",
					"OPENCODE_ZEN_BASE_URL",
					"ANTHROPIC_BASE_URL",
					"GEMINI_BASE_URL",
				}, nil
		}
		return []string{
			fmt.Sprintf("CUSTOM_BASE_URL=%s/openrouter/api/v1", base),
			fmt.Sprintf("OPENROUTER_BASE_URL=%s/openrouter/api/v1", base),
			fmt.Sprintf("OPENAI_BASE_URL=%s/openai/v1", base),
			fmt.Sprintf("OPENCODE_GO_BASE_URL=%s/opencode/v1", base),
			fmt.Sprintf("ANTHROPIC_BASE_URL=%s/anthropic", base),
			fmt.Sprintf("GEMINI_BASE_URL=%s/gemini", base),
		}, nil, nil

	case "amuse":
		if mode == config.ModeLocalOnly {
			return []string{
					fmt.Sprintf("OPENAI_BASE_URL=%s/local/v1", base),
					"AMUSE_LLM_API=chat_completions",
				}, []string{
					"OPENROUTER_BASE_URL",
					"ANTHROPIC_BASE_URL",
				}, nil
		}
		return []string{
			fmt.Sprintf("OPENAI_BASE_URL=%s/openai/v1", base),
		}, nil, nil

	case "muse":
		if mode == config.ModeLocalOnly {
			return []string{
					fmt.Sprintf("OPENAI_BASE_URL=%s/local/v1", base),
					fmt.Sprintf("OPENROUTER_BASE_URL=%s/local/v1", base),
				}, []string{
					"ANTHROPIC_BASE_URL",
				}, nil
		}
		return []string{
			fmt.Sprintf("OPENAI_BASE_URL=%s/openai/v1", base),
			fmt.Sprintf("OPENROUTER_BASE_URL=%s/openrouter/api/v1", base),
			fmt.Sprintf("ANTHROPIC_BASE_URL=%s/anthropic", base),
		}, nil, nil

	default:
		return nil, nil, fmt.Errorf("unknown harness %q (supported: goose, hermes, amuse, muse)", harness)
	}
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to policy.json")
	_ = fs.Parse(args)

	p, err := config.Load(*cfgPath, *cfgPath != "")
	if err != nil {
		return err
	}
	fmt.Printf("Airlock Doctor (v%s)\n", Version)
	fmt.Printf("  Listen addr:     http://%s\n", p.ListenAddr)
	fmt.Printf("  Local backend:   %s (default model: %s)\n", p.Local.BaseURL, p.Local.DefaultModel)

	c := &http.Client{Timeout: 2 * time.Second}
	if resp, err := c.Get("http://" + p.ListenAddr + "/health"); err == nil {
		resp.Body.Close()
		fmt.Printf("  Gate daemon:     UP (%s)\n", resp.Status)
	} else {
		fmt.Printf("  Gate daemon:     DOWN (%v)\n", err)
	}

	modelFound, err := proxy.CheckLocalHealth(p.Local.BaseURL, p.Local.DefaultModel)
	if err != nil {
		fmt.Printf("  Local inference: DOWN (%v) — local_only workflows will fail closed (503)\n", err)
	} else if !modelFound && p.Local.DefaultModel != "" {
		fmt.Printf("  Local inference: UP (%s), WARNING: default_model %q not listed in /v1/models\n", p.Local.BaseURL, p.Local.DefaultModel)
	} else {
		fmt.Printf("  Local inference: UP (%s, model %q verified)\n", p.Local.BaseURL, p.Local.DefaultModel)
	}

	// Check for unproxied local bridges that bypass Airlock.
	bridges := []struct {
		addr string
		desc string
	}{
		{"127.0.0.1:8011", "antigravity_bridge (spawns agy cloud CLI directly)"},
		{"127.0.0.1:8126", "amuse-builder-proxy (forwards directly to :8011)"},
		{"127.0.0.1:8765", "route-proxy (can auto-spill to OpenCode-Go / OpenRouter cloud)"},
		{"127.0.0.1:8317", "CLIProxyAPI relay (Meta subscription relay on :8317; clients pointed straight at it bypass Airlock — route them via /h/<harness>/w/<workflow>/cliproxy)"},
	}
	for _, b := range bridges {
		if conn, err := net.DialTimeout("tcp", b.addr, 300*time.Millisecond); err == nil {
			_ = conn.Close()
			fmt.Printf("  Bypass warning:  %s is listening (%s) — traffic hitting it directly bypasses Airlock\n", b.addr, b.desc)
		}
	}

	if _, ok := p.Upstreams["cliproxy"]; !ok {
		fmt.Printf("  Policy warning:  no \"cliproxy\" upstream configured — the CLIProxyAPI relay on 127.0.0.1:8317 cannot be reached through the gate, so Muse relay traffic stays unproxied\n")
	}
	if on, found := museContributorEnabled(museSettingsPath()); found && on {
		fmt.Printf("  Bypass warning:  Muse settings have contributor_mode_enabled=true — unwrapped muse runs pass the Meta provider unproxied and training-eligible; use `airlock wrap muse` (forces contributor off and routes through the gate) or turn Contributor mode off in muse /settings\n")
	}
	home, _ := os.UserHomeDir()
	for _, cfg := range hermesConfigCandidates(home) {
		urls, found := directRelayBaseURLs(cfg, p.ListenAddr)
		if !found {
			continue
		}
		for _, u := range urls {
			fmt.Printf("  Bypass warning:  Hermes config %s points base_url straight at %s — that traffic reaches the relay/Meta without passing Airlock; route it via http://%s/h/hermes/w/<workflow>/cliproxy instead\n", cfg, u, p.ListenAddr)
		}
	}

	out, err := exec.Command("/sbin/pfctl", "-s", "info").CombinedOutput()
	if err != nil {
		fmt.Printf("  OS egress fw:    UNVERIFIED (pfctl needs sudo; env-var routing alone is advisory — use LuLu or Little Snitch for per-process OS egress enforcement)\n")
	} else if strings.Contains(string(out), "Status: Enabled") {
		fmt.Printf("  OS egress fw:    pf ENABLED (note: pf tables resolve CDN domains once at load time; pair with LuLu/Little Snitch for dynamic domain blocking)\n")
	} else {
		fmt.Printf("  OS egress fw:    pf DISABLED (direct cloud egress is not blocked at OS level)\n")
	}
	return nil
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

func openPersistentVault(cfgPath string, forceOpaque bool) (*vault.Store, error) {
	p, err := config.Load(cfgPath, cfgPath != "")
	if err != nil {
		return nil, err
	}
	if p.VaultPersistPath == "" || p.VaultKeyPath == "" {
		return nil, fmt.Errorf("vault persistence is disabled in policy (vault_persist_path / vault_key_path empty)")
	}
	st := vault.NewStore(p.SessionTTL())
	st.SetFormatPreserving(p.FormatPreservingTokens && !forceOpaque)
	if err := st.EnablePersistence(p.VaultPersistPath, p.VaultKeyPath); err != nil {
		st.Close()
		return nil, err
	}
	return st, nil
}

func cmdVault(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: airlock vault <stage|resolve|purge> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "stage":
		fs := flag.NewFlagSet("vault stage", flag.ExitOnError)
		cfgPath := fs.String("config", "", "path to policy.json")
		sessID := fs.String("session", "default", "session ID")
		cat := fs.String("category", "entity", "vault category (e.g. pii_contact, entity, person, org, finance_account, identity)")
		val := fs.String("value", "", "value to stage (reads stdin if omitted)")
		opaque := fs.Bool("opaque", false, "mint opaque AIRLOCK_* handle instead of format-preserving token")
		_ = fs.Parse(rest)

		if strings.EqualFold(strings.TrimSpace(*cat), "secret") {
			return fmt.Errorf("refusing to stage category 'secret': live credentials must stay in env vars / secret manager")
		}
		rawVal := *val
		if rawVal == "" {
			b, err := io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
			rawVal = strings.TrimRight(string(b), "\r\n")
		}
		if rawVal == "" {
			return fmt.Errorf("value must not be empty")
		}
		st, err := openPersistentVault(*cfgPath, *opaque)
		if err != nil {
			return err
		}
		defer st.Close()
		tok := st.Get(*sessID).GetOrCreate(*cat, rawVal)
		if err := st.Save(); err != nil {
			return err
		}
		fmt.Println(tok)
		return nil

	case "resolve":
		fs := flag.NewFlagSet("vault resolve", flag.ExitOnError)
		cfgPath := fs.String("config", "", "path to policy.json")
		sessID := fs.String("session", "", "optional session ID (searches all active sessions if empty)")
		_ = fs.Parse(rest)

		var input string
		if fs.NArg() > 0 {
			input = strings.Join(fs.Args(), " ")
		} else {
			b, err := io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
			input = string(b)
		}
		st, err := openPersistentVault(*cfgPath, false)
		if err != nil {
			return err
		}
		defer st.Close()
		fmt.Print(st.ResolveAll(*sessID, input))
		return nil

	case "purge":
		fs := flag.NewFlagSet("vault purge", flag.ExitOnError)
		cfgPath := fs.String("config", "", "path to policy.json")
		sessID := fs.String("session", "", "session ID to purge")
		all := fs.Bool("all", false, "purge all sessions")
		_ = fs.Parse(rest)

		st, err := openPersistentVault(*cfgPath, false)
		if err != nil {
			return err
		}
		defer st.Close()
		if *all {
			n := st.PurgeAll()
			fmt.Printf("purged %d session(s)\n", n)
			return nil
		}
		if *sessID == "" {
			return fmt.Errorf("specify --session <id> or --all")
		}
		if st.PurgeSession(*sessID) {
			fmt.Printf("purged session %q\n", *sessID)
		} else {
			fmt.Printf("session %q not found\n", *sessID)
		}
		return nil

	default:
		return fmt.Errorf("unknown vault subcommand %q (expected stage, resolve, or purge)", sub)
	}
}
