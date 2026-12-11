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

const Version = "2.54.0"

// Options holds global CLI flags supported across every subcommand.
type Options struct {
	JSONOutput    bool
	DryRun        bool
	Intent        string
	ServerURL     string
	AgentToken    string
	SigningSecret string
	AdminToken    string
}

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

// parseArgs extracts global flags (--json, --dry-run, --intent, --server, --token, --signing-secret, --admin-token)
// from anywhere in argv so agents can place flags before or after subcommands without error.
func (a *App) parseArgs(argv []string) (Options, []string, map[string]string, error) {
	opts := Options{
		ServerURL:     a.getenv("WHYSIGNAGE_URL"),
		AgentToken:    a.getenv("WHYSIGNAGE_AGENT_TOKEN"),
		SigningSecret: a.getenv("WHYSIGNAGE_AGENT_SIGNING_SECRET"),
		AdminToken:    a.getenv("WHYSIGNAGE_ADMIN_TOKEN"),
	}
	if opts.ServerURL == "" {
		opts.ServerURL = "http://127.0.0.1:8080"
	}

	var positional []string
	flags := map[string]string{}

	for i := 0; i < len(argv); i++ {
		arg := argv[i]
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

		// Boolean global flags
		switch name {
		case "json":
			if hasEq {
				opts.JSONOutput = strings.EqualFold(val, "true") || val == "1"
			} else {
				opts.JSONOutput = true
			}
			continue
		case "dry-run":
			if hasEq {
				opts.DryRun = strings.EqualFold(val, "true") || val == "1"
			} else {
				opts.DryRun = true
			}
			continue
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
		case "signing-secret":
			opts.SigningSecret = val
		case "admin-token":
			opts.AdminToken = val
		default:
			flags[name] = val
		}
	}
	return opts, positional, flags, nil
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
		return a.writeErr(opts, ExitValidationOrCapability, "flag_parse_error", err.Error(), nil)
	}
	if len(pos) == 0 || pos[0] == "help" {
		return a.writeResult(opts, ExitOK, map[string]any{
			"name":    "whysignage-cli",
			"version": Version,
			"global_flags": []string{
				"--json (structured JSON stdout, diagnostics stderr)",
				"--dry-run (validate permissions, device_capabilities & schema without mutating)",
				"--intent <reason> (mandatory >=10 chars audit intent_reason on mutations)",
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

	cl := client.New(opts.ServerURL, opts.AgentToken, opts.SigningSecret, opts.AdminToken)
	if a.HTTPClient != nil {
		cl.HTTPClient = a.HTTPClient
	}

	// Route command
	group := pos[0]
	sub := ""
	if len(pos) > 1 {
		sub = pos[1]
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
		case "exchange":
			return a.execHTTP(ctx, cl, opts, http.MethodPost, "/api/v1/oauth/token", map[string]any{
				"grant_type":    "authorization_code",
				"code":          flags["code"],
				"client_id":     flags["client-id"],
				"redirect_uri":  flags["redirect-uri"],
				"code_verifier": flags["code-verifier"],
			}, false)
		case "refresh":
			return a.execHTTP(ctx, cl, opts, http.MethodPost, "/api/v1/oauth/token", map[string]any{
				"grant_type":    "refresh_token",
				"refresh_token": flags["refresh-token"],
			}, false)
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
