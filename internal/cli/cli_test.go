package cli

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, body any) *http.Response {
	raw, _ := json.Marshal(body)
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

func TestCLIJSONStdoutPurityAndDryRun(t *testing.T) {
	var capturedPath string
	var capturedBody map[string]any
	var capturedAuth string

	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				capturedPath = r.URL.Path
				capturedAuth = r.Header.Get("Authorization")
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &capturedBody)
				return jsonResponse(http.StatusOK, map[string]any{
					"dry_run":        true,
					"valid":          true,
					"preview_width":  1920,
					"preview_height": 1080,
				}), nil
			}),
		},
	}

	code := app.Run(context.Background(), []string{
		"slides", "create",
		"--json",
		"--dry-run",
		"--server", "https://signage.example.test",
		"--token", "wsao_test_agent_tok",
		"--intent", "Preview summer promo slide for checkout screens",
		"--title", "Promo Estate",
		"--headline", "Sconto 20% oggi",
		"--tags", "promo-cassa",
	})

	if code != ExitOK {
		t.Fatalf("expected exit %d for dry-run OK, got %d (stdout=%s stderr=%s)", ExitOK, code, stdout.String(), stderr.String())
	}
	if capturedPath != "/api/v1/agent/drafts" {
		t.Fatalf("unexpected request path: %s", capturedPath)
	}
	if capturedAuth != "Bearer wsao_test_agent_tok" {
		t.Fatalf("unexpected Authorization header: %q", capturedAuth)
	}
	if capturedBody["action"] != "create_slide" {
		t.Fatalf("expected action create_slide, got %#v", capturedBody["action"])
	}
	payload, ok := capturedBody["payload"].(map[string]any)
	if !ok {
		t.Fatalf("missing payload object in request body: %#v", capturedBody)
	}
	if payload["dry_run"] != true {
		t.Fatalf("expected payload.dry_run=true, got %#v", payload["dry_run"])
	}

	// stdout MUST be 100% valid structured JSON with zero diagnostic pollution.
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("stdout is not valid JSON: %v (raw=%q)", err, stdout.String())
	}
	if parsed["ok"] != true || int(parsed["exit_code"].(float64)) != ExitOK {
		t.Fatalf("unexpected stdout JSON envelope: %#v", parsed)
	}
	// Diagnostics must go exclusively to stderr.
	if !strings.Contains(stderr.String(), "whysignage-cli slides create") {
		t.Fatalf("expected diagnostic trace on stderr, got %q", stderr.String())
	}
}

func TestCLIIntentValidationClientSideExit2(t *testing.T) {
	called := false
	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				called = true
				return jsonResponse(http.StatusOK, map[string]any{}), nil
			}),
		},
	}

	code := app.Run(context.Background(), []string{
		"--json",
		"slides", "create",
		"--intent", "too short",
		"--title", "Promo",
		"--headline", "Hi",
	})
	if code != ExitValidationOrCapability {
		t.Fatalf("expected exit %d for short --intent, got %d", ExitValidationOrCapability, code)
	}
	if called {
		t.Fatal("HTTP transport must not be called when client-side --intent validation fails")
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("stdout must still be valid JSON on error: %v (%q)", err, stdout.String())
	}
	if parsed["ok"] != false || parsed["error"] != "invalid_intent_reason" {
		t.Fatalf("unexpected error JSON: %#v", parsed)
	}
}

func TestCLIDeterministicExitCodes(t *testing.T) {
	tests := []struct {
		name       string
		httpStatus int
		body       map[string]any
		wantExit   int
		wantOK     bool
	}{
		{
			name:       "draft pending human approval (202 -> exit 4)",
			httpStatus: http.StatusAccepted,
			body: map[string]any{
				"draft_id":          "draft-123",
				"status":            "pending_approval",
				"preview_image_url": "/api/v1/agents/drafts/draft-123/preview.png",
			},
			wantExit: ExitDraftPendingApproval,
			wantOK:   true,
		},
		{
			name:       "capability mismatch or anti-injection (422 -> exit 2)",
			httpStatus: http.StatusUnprocessableEntity,
			body: map[string]any{
				"error": "capability_mismatch",
				"msg":   "target device does not support rtsp_native",
			},
			wantExit: ExitValidationOrCapability,
			wantOK:   false,
		},
		{
			name:       "blast-radius or denylist denied (403 -> exit 3)",
			httpStatus: http.StatusForbidden,
			body: map[string]any{
				"error": "blast_radius_denied",
				"msg":   "target tag vetrina is outside allowed_device_tags",
			},
			wantExit: ExitPermissionOrBlastRadius,
			wantOK:   false,
		},
		{
			name:       "agent quarantined rate-limit (429 -> exit 3)",
			httpStatus: http.StatusTooManyRequests,
			body: map[string]any{
				"error": "agent_quarantined",
				"msg":   "agent quarantined after repeated errors",
			},
			wantExit: ExitPermissionOrBlastRadius,
			wantOK:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			app := &App{
				Stdout: &stdout,
				Stderr: &stderr,
				Getenv: func(string) string { return "" },
				HTTPClient: &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						return jsonResponse(tc.httpStatus, tc.body), nil
					}),
				},
			}

			got := app.Run(context.Background(), []string{
				"--json",
				"--intent", "Assign promo plugin to tagged checkout displays",
				"plugins", "assign",
				"--plugin", "ticker",
				"--template", "tpl-1",
				"--zone", "zone-main",
				"--tags", "promo-cassa",
				"--config", `{"text":"Sconto 15%"}`,
			})
			if got != tc.wantExit {
				t.Fatalf("got exit %d, want %d (stdout=%s)", got, tc.wantExit, stdout.String())
			}
			var parsed map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
				t.Fatalf("stdout not valid JSON: %v", err)
			}
			if parsed["ok"] != tc.wantOK || int(parsed["exit_code"].(float64)) != tc.wantExit {
				t.Fatalf("unexpected envelope: %#v", parsed)
			}
		})
	}
}

func TestCLIHMACSigningHeaders(t *testing.T) {
	const testSecret = "cli-unit-hmac-key"
	var gotSig, gotTS, gotNonce, gotMethod, gotPath string
	var gotBody []byte

	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				gotSig = r.Header.Get("X-Agent-Signature")
				gotTS = r.Header.Get("X-Agent-Timestamp")
				gotNonce = r.Header.Get("X-Agent-Nonce")
				gotMethod = r.Method
				gotPath = r.URL.Path
				gotBody, _ = io.ReadAll(r.Body)
				return jsonResponse(http.StatusOK, map[string]any{"devices": []any{}}), nil
			}),
		},
	}

	code := app.Run(context.Background(), []string{
		"--json",
		"--server", "https://core.local",
		"--token", "wsao_tok",
		"--signing-secret", testSecret,
		"devices", "list",
		"--tag-expr", "promo-cassa",
	})
	if code != ExitOK {
		t.Fatalf("expected exit 0, got %d (%s)", code, stdout.String())
	}
	if gotSig == "" || gotTS == "" || gotNonce == "" {
		t.Fatalf("expected HMAC signing headers, got sig=%q ts=%q nonce=%q", gotSig, gotTS, gotNonce)
	}
	sum := sha256.Sum256(gotBody)
	canonical := strings.Join([]string{gotMethod, gotPath, gotTS, gotNonce, hex.EncodeToString(sum[:])}, "\n")
	mac := hmac.New(sha256.New, []byte(testSecret))
	_, _ = mac.Write([]byte(canonical))
	wantSig := hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("HMAC signature mismatch: got %s, want %s", gotSig, wantSig)
	}
}

func TestCLIOAuthRefreshAndKillSwitchAdminVsAgent(t *testing.T) {
	var lastPath, lastAuth string
	var lastBody map[string]any

	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				lastPath = r.URL.Path
				lastAuth = r.Header.Get("Authorization")
				raw, _ := io.ReadAll(r.Body)
				lastBody = nil
				_ = json.Unmarshal(raw, &lastBody)
				if r.URL.Path == "/api/v1/oauth/token" {
					return jsonResponse(http.StatusOK, map[string]any{
						"access_token":  "wsao_new_tok",
						"refresh_token": "wsar_new_ref",
						"expires_in":    900,
					}), nil
				}
				if lastAuth == "Bearer admin-jwt-ok" {
					return jsonResponse(http.StatusOK, map[string]any{
						"revoked":            true,
						"pqc_signed":         true,
						"manifest_sequences": []int{7},
					}), nil
				}
				return jsonResponse(http.StatusForbidden, map[string]any{
					"error": "agent_operation_denylisted",
					"msg":   "kill-switch requires workspace admin",
				}), nil
			}),
		},
	}

	// 1. OAuth refresh
	code := app.Run(context.Background(), []string{
		"--json",
		"oauth", "refresh",
		"--refresh-token", "wsar_old_ref",
	})
	if code != ExitOK || lastPath != "/api/v1/oauth/token" || lastBody["grant_type"] != "refresh_token" {
		t.Fatalf("oauth refresh failed: code=%d path=%s body=%#v", code, lastPath, lastBody)
	}

	// 2. Kill-switch without admin token (denied -> exit 3)
	stdout.Reset()
	code = app.Run(context.Background(), []string{
		"--json",
		"--token", "wsao_agent_only",
		"agents", "revoke-and-rollback",
		"--agent-id", "agent-42",
	})
	if code != ExitPermissionOrBlastRadius {
		t.Fatalf("expected exit %d when agent calls kill-switch without admin token, got %d", ExitPermissionOrBlastRadius, code)
	}

	// 3. Kill-switch with admin token (OK -> exit 0)
	stdout.Reset()
	code = app.Run(context.Background(), []string{
		"--json",
		"--admin-token", "admin-jwt-ok",
		"agents", "revoke-and-rollback",
		"--agent-id", "agent-42",
	})
	if code != ExitOK || lastPath != "/api/v1/agents/agent-42/revoke-and-rollback" || lastAuth != "Bearer admin-jwt-ok" {
		t.Fatalf("admin kill-switch failed: code=%d path=%s auth=%q", code, lastPath, lastAuth)
	}
}

func TestCLIStrictFlagsRejectUnknownAndTypoDryRun(t *testing.T) {
	called := false
	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				called = true
				return jsonResponse(http.StatusOK, map[string]any{}), nil
			}),
		},
	}

	// Typo --dryrun must NOT consume --intent or execute a live mutation!
	code := app.Run(context.Background(), []string{
		"slides", "create",
		"--json",
		"--dryrun",
		"--intent", "Valid intent reason for promo slide",
		"--title", "Promo",
		"--headline", "Offer",
	})
	if code != ExitValidationOrCapability {
		t.Fatalf("expected exit %d for unknown flag --dryrun, got %d (stdout=%s stderr=%s)", ExitValidationOrCapability, code, stdout.String(), stderr.String())
	}
	if called {
		t.Fatal("HTTP transport MUST NOT be called when an unknown flag is passed")
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("stdout must be valid JSON on unknown_flag: %v (%q)", err, stdout.String())
	}
	if parsed["error"] != "unknown_flag" || !strings.Contains(parsed["msg"].(string), "--dry-run") {
		t.Fatalf("unexpected error JSON for --dryrun: %#v", parsed)
	}

	// Valid flag for another subcommand must also be rejected on devices list
	stdout.Reset()
	code = app.Run(context.Background(), []string{
		"--json", "devices", "list", "--headline", "wrong-cmd",
	})
	if code != ExitValidationOrCapability {
		t.Fatalf("expected exit %d for wrong-subcommand flag, got %d", ExitValidationOrCapability, code)
	}
}

func TestCLICleartextHTTPBlockedOnNonLoopbackAndSecretFiles(t *testing.T) {
	called := false
	var gotAuth string
	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(string) string { return "" },
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				called = true
				gotAuth = r.Header.Get("Authorization")
				return jsonResponse(http.StatusOK, map[string]any{"devices": []any{}}), nil
			}),
		},
	}

	// 1. Cleartext http:// to non-loopback host MUST be blocked by default
	code := app.Run(context.Background(), []string{
		"--json",
		"--server", "http://signage.remote.example",
		"--token", "wsao_should_not_leak",
		"devices", "list",
	})
	if code != ExitValidationOrCapability || called {
		t.Fatalf("expected exit %d without network call for cleartext remote http, got code=%d called=%v", ExitValidationOrCapability, code, called)
	}
	if !strings.Contains(stdout.String(), "insecure_cleartext_transport") {
		t.Fatalf("expected insecure_cleartext_transport error, got %s", stdout.String())
	}

	// 2. Explicit --allow-insecure-http permits remote http:// with warning on stderr
	stdout.Reset()
	stderr.Reset()
	code = app.Run(context.Background(), []string{
		"--json",
		"--allow-insecure-http",
		"--server", "http://signage.remote.example",
		"--token", "wsao_explicit_optin",
		"devices", "list",
	})
	if code != ExitOK || !called {
		t.Fatalf("expected exit 0 with --allow-insecure-http, got %d (%s)", code, stdout.String())
	}
	if !strings.Contains(stderr.String(), "cleartext http://") || !strings.Contains(stderr.String(), "shell history") {
		t.Fatalf("expected cleartext & argv secret warnings on stderr, got %q", stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("stdout must remain pure JSON despite stderr warnings: %v (%q)", err, stdout.String())
	}

	// 3. --token-file avoids argv warning cleanly
	tokPath := filepath.Join(t.TempDir(), "agent.tok")
	if err := os.WriteFile(tokPath, []byte("wsao_from_file_secure\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	gotAuth = ""
	code = app.Run(context.Background(), []string{
		"--json",
		"--server", "https://signage.remote.example",
		"--token-file", tokPath,
		"devices", "list",
	})
	if code != ExitOK || gotAuth != "Bearer wsao_from_file_secure" {
		t.Fatalf("expected --token-file auth success, got code=%d auth=%q", code, gotAuth)
	}
	if strings.Contains(stderr.String(), "shell history") {
		t.Fatalf("did not expect argv secret warning when using --token-file, got %q", stderr.String())
	}
}

func TestOAuthRefreshUsesOwnerOnlyFile(t *testing.T) {
	credentialPath := filepath.Join(t.TempDir(), "refresh-token")
	if err := os.WriteFile(credentialPath, []byte("fixture-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	app := NewApp(&out, &diag)
	app.Getenv = func(string) string { return "" }
	app.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var grant struct {
			GrantType string `json:"grant_type"`
			Token     string `json:"refresh_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&grant); err != nil {
			t.Fatal(err)
		}
		if grant.GrantType != "refresh_token" || grant.Token != "fixture-token" {
			t.Fatal("expected grant configured from private credential file")
		}
		return jsonResponse(http.StatusOK, map[string]bool{"ok": true}), nil
	})}
	if code := app.Run(context.Background(), []string{"oauth", "refresh", "--json", "--refresh-token-file", credentialPath}); code != ExitOK {
		t.Fatalf("unexpected exit code %d: %s", code, diag.String())
	}
	if strings.Contains(diag.String(), "fixture-token") || strings.Contains(out.String(), "fixture-token") {
		t.Fatal("should not echo credential input")
	}
}
