package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/whysignage/whysignage-cli/internal/client"
)

const Version = "2.54.2"

// Options holds global CLI flags supported across every subcommand.
type Options struct {
	JSONOutput        bool
	DryRun            bool
	AllowInsecureHTTP bool
	Intent            string
	ServerURL         string
	AgentToken        string
	SigningSecret     string
	AdminToken        string
	ArgvSecretPassed  bool
}

var knownGlobalBoolFlags = map[string]struct{}{
	"json":                {},
	"dry-run":             {},
	"allow-insecure-http": {},
}

var knownGlobalValueFlags = map[string]struct{}{
	"intent":              {},
	"server":              {},
	"token":               {},
	"token-file":          {},
	"signing-secret":      {},
	"signing-secret-file": {},
	"admin-token":         {},
	"admin-token-file":    {},
}

var allowedSubcommandFlags = map[string]map[string]struct{}{
	"devices list":               {"tag-expr": {}},
	"devices capabilities":       {"id": {}},
	"devices schedule":           {"id": {}},
	"plugins catalog":            {},
	"plugins assign":             {"plugin": {}, "template": {}, "zone": {}, "config": {}, "mode": {}, "tags": {}},
	"playlists list":             {},
	"playlists update":           {"playlist": {}, "items": {}, "name": {}, "tags": {}},
	"slides create":              {"preset": {}, "title": {}, "headline": {}, "subheadline": {}, "body": {}, "price-badge": {}, "accent-color": {}, "qr-url": {}, "duration-ms": {}, "playlist": {}, "template": {}, "zone": {}, "tags": {}},
	"drafts get":                 {"id": {}},
	"analytics pop-summary":      {},
	"oauth exchange":             {"code": {}, "code-file": {}, "client-id": {}, "client-secret": {}, "client-secret-file": {}, "redirect-uri": {}, "code-verifier": {}, "code-verifier-file": {}, "resource": {}},
	"oauth refresh":              {"refresh-token": {}, "refresh-token-file": {}, "client-id": {}, "client-secret": {}, "client-secret-file": {}, "scope": {}, "resource": {}},
	"agents revoke-and-rollback": {"agent-id": {}},
}

var knownSubcommandValueFlags = func() map[string]struct{} {
	all := map[string]struct{}{}
	for _, m := range allowedSubcommandFlags {
		for k := range m {
			all[k] = struct{}{}
		}
	}
	return all
}()

// App encapsulates CLI execution for deterministic testing and zero-stdout-pollution JSON output.
type App struct {
	Stdout     io.Writer
	Stderr     io.Writer
	HTTPClient *http.Client
	Getenv     func(string) string
}

func NewApp(stdout, stderr io.Writer) *App {
	return &App{
		Stdout: stdout,
		Stderr: stderr,
		Getenv: os.Getenv,
	}
}

func (a *App) getenv(key string) string {
	if a.Getenv != nil {
		return a.Getenv(key)
	}
	return os.Getenv(key)
}

func (a *App) diag(format string, args ...any) {
	if a.Stderr != nil {
		_, _ = fmt.Fprintf(a.Stderr, format+"\n", args...)
	}
}

func (a *App) writeResult(opts Options, code int, data any) int {
	if opts.JSONOutput {
		out := map[string]any{
			"ok":        code == ExitOK || code == ExitDraftPendingApproval,
			"exit_code": code,
			"result":    data,
		}
		enc := json.NewEncoder(a.Stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(out)
		return code
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintf(a.Stdout, "%v\n", data)
	} else {
		_, _ = fmt.Fprintln(a.Stdout, string(raw))
	}
	return code
}

func (a *App) writeErr(opts Options, code int, errCode, msg string, details any) int {
	a.diag("error [%d/%s]: %s", code, errCode, msg)
	if opts.JSONOutput {
		payload := map[string]any{
			"ok":        false,
			"exit_code": code,
			"error":     errCode,
			"msg":       msg,
		}
		if details != nil {
			payload["details"] = details
		}
		enc := json.NewEncoder(a.Stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(payload)
		return code
	}
	return code
}

const maxSecretFileBytes = 64 << 10

func privateSecretFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}

func readSecretFile(path string) (string, error) {
	path = strings.TrimSpace(path)
	before, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !privateSecretFile(before) {
		return "", fmt.Errorf("secret file must be a regular file readable only by its owner")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !privateSecretFile(info) || !os.SameFile(before, info) {
		return "", fmt.Errorf("secret file changed or is not owner-only")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxSecretFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxSecretFileBytes {
		return "", fmt.Errorf("secret file exceeds size limit")
	}
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "", fmt.Errorf("secret file is empty")
	}
	return val, nil
}

func (a *App) oauthSecret(flags map[string]string, name, env string) (string, error) {
	raw, rawSet := flags[name]
	file, fileSet := flags[name+"-file"]
	switch {
	case rawSet && fileSet:
		return "", fmt.Errorf("provide only one credential input for OAuth %s", name)
	case fileSet:
		return readSecretFile(file)
	case rawSet:
		return raw, nil
	default:
		return strings.TrimSpace(a.getenv(env)), nil
	}
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func validateServerTransportSecurity(serverURL string, allowInsecureHTTP bool) (warnCleartext bool, err error) {
	u, pErr := url.Parse(strings.TrimSpace(serverURL))
	if pErr != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false, fmt.Errorf("invalid --server URL (expected https://... or local http://127.0.0.1:..., without credentials, query or fragment)")
	}
	if u.Scheme == "http" && !isLoopbackHostname(u.Hostname()) {
		if !allowInsecureHTTP {
			return false, fmt.Errorf("refusing to transmit credentials over cleartext http:// to non-loopback host %q; use https:// or explicitly pass --allow-insecure-http", u.Host)
		}
		return true, nil
	}
	return false, nil
}

func unknownFlagError(flagToken string) error {
	clean := strings.TrimLeft(flagToken, "-")
	switch clean {
	case "dryrun", "dry_run":
		return fmt.Errorf("unknown flag %s (did you mean --dry-run?)", flagToken)
	case "allowinsecurehttp":
		return fmt.Errorf("unknown flag %s (did you mean --allow-insecure-http?)", flagToken)
	default:
		return fmt.Errorf("unknown flag %s", flagToken)
	}
}

// parseArgs strictly extracts known global and subcommand flags from anywhere in argv,
// rejecting any unknown flag (such as --dryrun) immediately instead of silently consuming arguments.
func (a *App) parseArgs(argv []string) (Options, []string, map[string]string, error) {
	opts := Options{
		AllowInsecureHTTP: strings.EqualFold(strings.TrimSpace(a.getenv("WHYSIGNAGE_ALLOW_INSECURE_HTTP")), "true") || strings.TrimSpace(a.getenv("WHYSIGNAGE_ALLOW_INSECURE_HTTP")) == "1",
		ServerURL:         a.getenv("WHYSIGNAGE_URL"),
		AgentToken:        a.getenv("WHYSIGNAGE_AGENT_TOKEN"),
		SigningSecret:     a.getenv("WHYSIGNAGE_AGENT_SIGNING_SECRET"),
		AdminToken:        a.getenv("WHYSIGNAGE_ADMIN_TOKEN"),
	}
	if opts.ServerURL == "" {
		opts.ServerURL = "http://127.0.0.1:8080"
	}

	// Pre-scan --json so even flag parse errors emit structured JSON on stdout when --json is present.
	for _, arg := range argv {
		if arg == "--json" || strings.EqualFold(arg, "--json=true") || arg == "--json=1" {
			opts.JSONOutput = true
		}
	}

	var positional []string
	flags := map[string]string{}

	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "-h" || arg == "--help" {
			positional = append(positional, "help")
			continue
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
			return opts, nil, nil, unknownFlagError(arg)
		}
		if !strings.HasPrefix(arg, "--") {
			positional = append(positional, arg)
			continue
		}
		name := strings.TrimPrefix(arg, "--")
		val := ""
		hasEq := false
		if eqIdx := strings.IndexByte(name, '='); eqIdx >= 0 {
			val = name[eqIdx+1:]
			name = name[:eqIdx]
			hasEq = true
		}

		if _, isBool := knownGlobalBoolFlags[name]; isBool {
			bVal := true
			if hasEq {
				bVal = strings.EqualFold(val, "true") || val == "1"
			}
			switch name {
			case "json":
				opts.JSONOutput = bVal
			case "dry-run":
				opts.DryRun = bVal
			case "allow-insecure-http":
				opts.AllowInsecureHTTP = bVal
			}
			continue
		}

		_, isGlobalVal := knownGlobalValueFlags[name]
		_, isSubVal := knownSubcommandValueFlags[name]
		if !isGlobalVal && !isSubVal {
			return opts, nil, nil, unknownFlagError("--" + name)
		}

		if !hasEq {
			if i+1 >= len(argv) {
				return opts, nil, nil, fmt.Errorf("missing value for flag --%s", name)
			}
			i++
			val = argv[i]
		}

		switch name {
		case "intent":
			opts.Intent = val
		case "server":
			opts.ServerURL = val
		case "token":
			opts.AgentToken = val
			opts.ArgvSecretPassed = true
		case "token-file":
			secret, err := readSecretFile(val)
			if err != nil {
				return opts, nil, nil, fmt.Errorf("failed reading --token-file: %w", err)
			}
			opts.AgentToken = secret
		case "signing-secret":
			opts.SigningSecret = val
			opts.ArgvSecretPassed = true
		case "signing-secret-file":
			secret, err := readSecretFile(val)
			if err != nil {
				return opts, nil, nil, fmt.Errorf("failed reading --signing-secret-file: %w", err)
			}
			opts.SigningSecret = secret
		case "admin-token":
			opts.AdminToken = val
			opts.ArgvSecretPassed = true
		case "admin-token-file":
			secret, err := readSecretFile(val)
			if err != nil {
				return opts, nil, nil, fmt.Errorf("failed reading --admin-token-file: %w", err)
			}
			opts.AdminToken = secret
		default:
			switch name {
			case "refresh-token", "client-secret", "code", "code-verifier":
				opts.ArgvSecretPassed = true
			}
			flags[name] = val
		}
	}
	return opts, positional, flags, nil
}

func validateSubcommandFlags(cmdKey string, flags map[string]string) error {
	allowed, ok := allowedSubcommandFlags[cmdKey]
	if !ok {
		return nil
	}
	for k := range flags {
		if _, exists := allowed[k]; !exists {
			return fmt.Errorf("unknown flag --%s for command %q", k, cmdKey)
		}
	}
	return nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func decodeRawJSON(raw []byte) any {
	var v any
	if err := json.Unmarshal(raw, &v); err == nil {
		return v
	}
	return map[string]any{"raw": strings.TrimSpace(string(raw))}
}

// Run executes a CLI invocation and returns one of the deterministic exit codes (0, 1, 2, 3, 4).
func (a *App) Run(ctx context.Context, argv []string) int {
	opts, pos, flags, err := a.parseArgs(argv)
	if err != nil {
		errCode := "flag_parse_error"
		if strings.Contains(err.Error(), "unknown flag") {
			errCode = "unknown_flag"
		}
		return a.writeErr(opts, ExitValidationOrCapability, errCode, err.Error(), nil)
	}
	if len(pos) == 0 || pos[0] == "help" {
		return a.writeResult(opts, ExitOK, map[string]any{
			"name":    "whysignage-cli",
			"version": Version,
			"global_flags": []string{
				"--json (structured JSON stdout, diagnostics stderr)",
				"--dry-run (validate permissions, device_capabilities & schema without mutating)",
				"--intent <reason> (mandatory >=10 chars audit intent_reason on mutations)",
				"--token-file <path> / WHYSIGNAGE_AGENT_TOKEN (preferred secure credential input)",
				"--admin-token-file <path> / WHYSIGNAGE_ADMIN_TOKEN (preferred admin credential input)",
				"--allow-insecure-http (explicit opt-in for cleartext http:// on non-loopback hosts)",
			},
			"exit_codes": map[string]int{
				"ok":                         ExitOK,
				"validation_or_capability":   ExitValidationOrCapability,
				"permission_or_blast_radius": ExitPermissionOrBlastRadius,
				"draft_pending_approval":     ExitDraftPendingApproval,
			},
			"commands": []string{
				"devices list",
				"devices capabilities <id>",
				"devices schedule <id>",
				"plugins catalog",
				"plugins assign",
				"playlists list",
				"playlists update",
				"slides create",
				"drafts get <draft-id>",
				"analytics pop-summary",
				"oauth exchange",
				"oauth refresh",
				"agents revoke-and-rollback",
				"version",
			},
		})
	}
	if pos[0] == "version" {
		return a.writeResult(opts, ExitOK, map[string]any{
			"name":    "whysignage-cli",
			"version": Version,
		})
	}

	group := pos[0]
	sub := ""
	if len(pos) > 1 {
		sub = pos[1]
	}
	cmdKey := strings.TrimSpace(group + " " + sub)
	if err := validateSubcommandFlags(cmdKey, flags); err != nil {
		return a.writeErr(opts, ExitValidationOrCapability, "unknown_flag", err.Error(), nil)
	}

	if opts.ArgvSecretPassed {
		a.diag("warning: passing credentials via a literal argument exposes secrets in shell history and process listings; pass the corresponding --*-file option or environment variable")
	}

	warnHTTP, transErr := validateServerTransportSecurity(opts.ServerURL, opts.AllowInsecureHTTP)
	if transErr != nil {
		return a.writeErr(opts, ExitValidationOrCapability, "insecure_cleartext_transport", transErr.Error(), nil)
	}
	if warnHTTP {
		a.diag("warning: sending credentials over cleartext http:// to non-loopback server %s (--allow-insecure-http enabled)", opts.ServerURL)
	}

	cl := client.New(opts.ServerURL, opts.AgentToken, opts.SigningSecret, opts.AdminToken)
	if a.HTTPClient != nil {
		cl.HTTPClient = a.HTTPClient
	}

	a.diag("whysignage-cli %s %s (dry_run=%v)", group, sub, opts.DryRun)

	switch group {
	case "devices":
		switch sub {
		case "list":
			q := ""
			if te := strings.TrimSpace(flags["tag-expr"]); te != "" {
				q = "?tag_expr=" + url.QueryEscape(te)
			}
			return a.execHTTP(ctx, cl, opts, http.MethodGet, "/api/v1/agent/devices"+q, nil, false)
		case "capabilities":
			id := flags["id"]
			if id == "" && len(pos) > 2 {
				id = pos[2]
			}
			if id == "" {
				return a.writeErr(opts, ExitValidationOrCapability, "missing_device_id", "device id required", nil)
			}
			return a.execHTTP(ctx, cl, opts, http.MethodGet, "/api/v1/agent/devices/"+url.PathEscape(id)+"/capabilities", nil, false)
		case "schedule":
			id := flags["id"]
			if id == "" && len(pos) > 2 {
				id = pos[2]
			}
			if id == "" {
				return a.writeErr(opts, ExitValidationOrCapability, "missing_device_id", "device id required", nil)
			}
			return a.execHTTP(ctx, cl, opts, http.MethodGet, "/api/v1/agent/devices/"+url.PathEscape(id)+"/schedule", nil, false)
		default:
			return a.writeErr(opts, ExitValidationOrCapability, "unknown_subcommand", "unknown devices subcommand: "+sub, nil)
		}

	case "plugins":
		switch sub {
		case "catalog":
			return a.execHTTP(ctx, cl, opts, http.MethodGet, "/api/v1/agent/plugins/catalog", nil, false)
		case "assign":
			if utf8.RuneCountInString(strings.TrimSpace(opts.Intent)) < 10 {
				return a.writeErr(opts, ExitValidationOrCapability, "invalid_intent_reason", "--intent must be at least 10 characters", nil)
			}
			var cfg map[string]any
			rawCfg := strings.TrimSpace(flags["config"])
			if rawCfg == "" {
				cfg = map[string]any{}
			} else if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
				return a.writeErr(opts, ExitValidationOrCapability, "invalid_config_json", "invalid --config JSON: "+err.Error(), nil)
			}
			payload := map[string]any{
				"intent_reason": strings.TrimSpace(opts.Intent),
				"plugin_id":     flags["plugin"],
				"template_id":   flags["template"],
				"zone_id":       flags["zone"],
				"config":        cfg,
				"dry_run":       opts.DryRun,
			}
			if m := strings.TrimSpace(flags["mode"]); m != "" {
				payload["mode"] = m
			}
			if tags := splitCSV(flags["tags"]); len(tags) > 0 {
				payload["target_tags"] = tags
			}
			return a.execHTTP(ctx, cl, opts, http.MethodPost, "/api/v1/agent/drafts", map[string]any{
				"action":  "assign_plugin",
				"payload": payload,
			}, false)
		default:
			return a.writeErr(opts, ExitValidationOrCapability, "unknown_subcommand", "unknown plugins subcommand: "+sub, nil)
		}

	case "playlists":
		switch sub {
		case "list":
			return a.execHTTP(ctx, cl, opts, http.MethodGet, "/api/v1/agent/playlists", nil, false)
		case "update":
			if utf8.RuneCountInString(strings.TrimSpace(opts.Intent)) < 10 {
				return a.writeErr(opts, ExitValidationOrCapability, "invalid_intent_reason", "--intent must be at least 10 characters", nil)
			}
			var items []any
			rawItems := strings.TrimSpace(flags["items"])
			if rawItems == "" {
				return a.writeErr(opts, ExitValidationOrCapability, "missing_items", "--items JSON array is required", nil)
			}
			if err := json.Unmarshal([]byte(rawItems), &items); err != nil {
				return a.writeErr(opts, ExitValidationOrCapability, "invalid_items_json", "invalid --items JSON: "+err.Error(), nil)
			}
			payload := map[string]any{
				"intent_reason": strings.TrimSpace(opts.Intent),
				"playlist_id":   flags["playlist"],
				"items":         items,
				"dry_run":       opts.DryRun,
			}
			if n := strings.TrimSpace(flags["name"]); n != "" {
				payload["name"] = n
			}
			if tags := splitCSV(flags["tags"]); len(tags) > 0 {
				payload["target_tags"] = tags
			}
			return a.execHTTP(ctx, cl, opts, http.MethodPost, "/api/v1/agent/drafts", map[string]any{
				"action":  "update_playlist",
				"payload": payload,
			}, false)
		default:
			return a.writeErr(opts, ExitValidationOrCapability, "unknown_subcommand", "unknown playlists subcommand: "+sub, nil)
		}

	case "slides":
		if sub != "create" {
			return a.writeErr(opts, ExitValidationOrCapability, "unknown_subcommand", "unknown slides subcommand: "+sub, nil)
		}
		if utf8.RuneCountInString(strings.TrimSpace(opts.Intent)) < 10 {
			return a.writeErr(opts, ExitValidationOrCapability, "invalid_intent_reason", "--intent must be at least 10 characters", nil)
		}
		preset := strings.TrimSpace(flags["preset"])
		if preset == "" {
			preset = "promo_card"
		}
		payload := map[string]any{
			"intent_reason":   strings.TrimSpace(opts.Intent),
			"title":           flags["title"],
			"template_preset": preset,
			"headline":        flags["headline"],
			"dry_run":         opts.DryRun,
		}
		if v := flags["subheadline"]; v != "" {
			payload["subheadline"] = v
		}
		if v := flags["body"]; v != "" {
			payload["body"] = v
		}
		if v := flags["price-badge"]; v != "" {
			payload["price_badge"] = v
		}
		if v := flags["accent-color"]; v != "" {
			payload["accent_color"] = v
		}
		if v := flags["qr-url"]; v != "" {
			payload["qr_url"] = v
		}
		if v := flags["duration-ms"]; v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				payload["duration_ms"] = n
			}
		}
		if v := flags["playlist"]; v != "" {
			payload["target_playlist_id"] = v
		}
		if v := flags["template"]; v != "" {
			payload["target_template_id"] = v
		}
		if v := flags["zone"]; v != "" {
			payload["target_zone_id"] = v
		}
		if tags := splitCSV(flags["tags"]); len(tags) > 0 {
			payload["target_tags"] = tags
		}
		return a.execHTTP(ctx, cl, opts, http.MethodPost, "/api/v1/agent/drafts", map[string]any{
			"action":  "create_slide",
			"payload": payload,
		}, false)

	case "drafts":
		if sub != "get" {
			return a.writeErr(opts, ExitValidationOrCapability, "unknown_subcommand", "unknown drafts subcommand: "+sub, nil)
		}
		id := flags["id"]
		if id == "" && len(pos) > 2 {
			id = pos[2]
		}
		if id == "" {
			return a.writeErr(opts, ExitValidationOrCapability, "missing_draft_id", "draft id required", nil)
		}
		return a.execHTTP(ctx, cl, opts, http.MethodGet, "/api/v1/agent/drafts/"+url.PathEscape(id), nil, false)

	case "analytics":
		if sub != "pop-summary" {
			return a.writeErr(opts, ExitValidationOrCapability, "unknown_subcommand", "unknown analytics subcommand: "+sub, nil)
		}
		return a.execHTTP(ctx, cl, opts, http.MethodGet, "/api/v1/agent/analytics/proof-of-play/summary", nil, false)

	case "oauth":
		switch sub {
		case "exchange", "refresh":
			body := map[string]any{}
			credentialInputs := map[string]string{"client-secret": "WHYSIGNAGE_OAUTH_CLIENT_SECRET"}
			for _, name := range []string{"client-id", "scope", "resource", "redirect-uri"} {
				if val := flags[name]; val != "" {
					body[strings.ReplaceAll(name, "-", "_")] = val
				}
			}
			if sub == "exchange" {
				body["grant_type"] = "authorization_code"
				credentialInputs["code"] = "WHYSIGNAGE_OAUTH_CODE"
				credentialInputs["code-verifier"] = "WHYSIGNAGE_OAUTH_CODE_VERIFIER"
			} else {
				body["grant_type"] = "refresh_token"
				credentialInputs["refresh-token"] = "WHYSIGNAGE_OAUTH_REFRESH_TOKEN"
			}
			for name, env := range credentialInputs {
				credential, err := a.oauthSecret(flags, name, env)
				if err != nil {
					return a.writeErr(opts, ExitValidationOrCapability, "invalid_credential_input", err.Error(), nil)
				}
				if credential != "" {
					body[strings.ReplaceAll(name, "-", "_")] = credential
				}
			}
			return a.execHTTP(ctx, cl, opts, http.MethodPost, "/api/v1/oauth/token", body, false)
		default:
			return a.writeErr(opts, ExitValidationOrCapability, "unknown_subcommand", "unknown oauth subcommand: "+sub, nil)
		}

	case "agents":
		if sub != "revoke-and-rollback" {
			return a.writeErr(opts, ExitValidationOrCapability, "unknown_subcommand", "unknown agents subcommand: "+sub, nil)
		}
		agentID := flags["agent-id"]
		if agentID == "" && len(pos) > 2 {
			agentID = pos[2]
		}
		if agentID == "" {
			return a.writeErr(opts, ExitValidationOrCapability, "missing_agent_id", "--agent-id required", nil)
		}
		if opts.DryRun {
			return a.writeResult(opts, ExitOK, map[string]any{
				"dry_run":  true,
				"action":   "revoke_and_rollback",
				"agent_id": agentID,
			})
		}
		return a.execHTTP(ctx, cl, opts, http.MethodPost, "/api/v1/agents/"+url.PathEscape(agentID)+"/revoke-and-rollback", map[string]any{}, true)

	default:
		return a.writeErr(opts, ExitValidationOrCapability, "unknown_command", "unknown command: "+group, nil)
	}
}

func (a *App) execHTTP(ctx context.Context, cl *client.Client, opts Options, method, path string, payload any, useAdmin bool) int {
	status, raw, err := cl.DoJSON(ctx, method, path, payload, useAdmin)
	if err != nil {
		return a.writeErr(opts, ExitError, "transport_error", err.Error(), nil)
	}
	parsed := decodeRawJSON(raw)
	code := ExitCodeForHTTPStatus(status)
	if code == ExitOK || code == ExitDraftPendingApproval {
		return a.writeResult(opts, code, parsed)
	}
	errCode := fmt.Sprintf("http_%d", status)
	errMsg := http.StatusText(status)
	if m, ok := parsed.(map[string]any); ok {
		if e, ok := m["error"].(string); ok && e != "" {
			errCode = e
		}
		if ms, ok := m["msg"].(string); ok && ms != "" {
			errMsg = ms
		} else if ds, ok := m["error_description"].(string); ok && ds != "" {
			errMsg = ds
		}
	}
	return a.writeErr(opts, code, errCode, errMsg, parsed)
}
