package client

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client talks to WhySignage Core using OAuth 2.1 / Scoped Agent Tokens with optional HMAC-SHA256 signing.
type Client struct {
	BaseURL       string
	AgentToken    string
	SigningSecret string
	AdminToken    string
	HTTPClient    *http.Client
}

// New constructs a Client with safe defaults.
func New(baseURL, agentToken, signingSecret, adminToken string) *Client {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:8080"
	}
	return &Client{
		BaseURL:       baseURL,
		AgentToken:    strings.TrimSpace(agentToken),
		SigningSecret: strings.TrimSpace(signingSecret),
		AdminToken:    strings.TrimSpace(adminToken),
		HTTPClient:    &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) httpClient() *http.Client {
	client := http.Client{Timeout: 30 * time.Second}
	if c.HTTPClient != nil {
		client = *c.HTTPClient
	}
	// Every API path is fixed. Never forward a bearer, signed request or OAuth
	// grant body to a redirect target, even on the same host.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &client
}

func computeSignature(secret, method, reqPath, ts, nonce string, body []byte) string {
	sum := sha256.Sum256(body)
	canonical := strings.Join([]string{
		strings.ToUpper(strings.TrimSpace(method)),
		reqPath,
		ts,
		nonce,
		hex.EncodeToString(sum[:]),
	}, "\n")
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

func randomNonceHex() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// DoJSON sends an HTTP request with optional JSON payload and returns the status code and raw response body.
func (c *Client) DoJSON(ctx context.Context, method, pathAndQuery string, payload any, useAdminToken bool) (int, []byte, error) {
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("marshal request: %w", err)
		}
	}
	fullURL := c.BaseURL + pathAndQuery
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if useAdminToken {
		if c.AdminToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.AdminToken)
		}
	} else {
		if c.AgentToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.AgentToken)
		}
		if c.SigningSecret != "" {
			parsed, pErr := url.Parse(fullURL)
			signPath := pathAndQuery
			if pErr == nil && parsed.Path != "" {
				signPath = parsed.Path
			}
			ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
			nonce := randomNonceHex()
			req.Header.Set("X-Agent-Timestamp", ts)
			req.Header.Set("X-Agent-Nonce", nonce)
			req.Header.Set("X-Agent-Signature", computeSignature(c.SigningSecret, method, signPath, ts, nonce, body))
		}
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, raw, nil
}
