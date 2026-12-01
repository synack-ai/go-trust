package static

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestWhitelistExplicitEntityEndpoint(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public := ecdsaPubKeyToJWK(&key.PublicKey, "mapped-key")
	var expectedCalls, otherCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/service/jwks" {
			otherCalls.Add(1)
			http.NotFound(w, r)
			return
		}
		expectedCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{public}})
	}))
	defer server.Close()
	entity := "https://verifier.example.test"
	cfg := WhitelistConfig{
		Lists:               map[string][]string{"verifiers": {entity}},
		Actions:             map[string]string{"credential-verifier": "verifiers", "credential-issuer": "issuers"},
		AllowHTTP:           true,
		JWKSEndpoints:       map[string]string{entity: server.URL + "/service/jwks", server.URL: server.URL + "/service/jwks"},
		JWKSEndpointPattern: server.URL + "/must-not-be-used",
	}
	// Both supported configuration formats preserve exact entity IDs.
	for _, roundTrip := range []struct {
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
	}{{json.Marshal, json.Unmarshal}, {yaml.Marshal, yaml.Unmarshal}} {
		raw, err := roundTrip.marshal(cfg)
		require.NoError(t, err)
		var decoded WhitelistConfig
		require.NoError(t, roundTrip.unmarshal(raw, &decoded))
		require.Equal(t, cfg.JWKSEndpoints, decoded.JWKSEndpoints)
	}
	reg := NewWhitelistRegistry(WithWhitelistConfig(cfg))
	require.NoError(t, reg.Refresh(t.Context()))
	req := &authzen.EvaluationRequest{Subject: authzen.Subject{ID: entity}, Action: &authzen.Action{Name: "credential-verifier"}, Resource: authzen.Resource{Type: "jwk", Key: []any{public}}}
	resp, err := reg.Evaluate(t.Context(), req)
	require.NoError(t, err)
	require.True(t, resp.Decision)
	require.Equal(t, int32(1), expectedCalls.Load())
	require.Zero(t, otherCalls.Load())

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, tc := range []struct {
		name, subject, role string
		key                 any
	}{
		{"wrong key", entity, "credential-verifier", ecdsaPubKeyToJWK(&otherKey.PublicKey, "wrong")},
		{"wrong role", entity, "credential-issuer", public},
		{"mapped URL is not a trusted identity", server.URL, "credential-verifier", public},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := reg.Evaluate(t.Context(), &authzen.EvaluationRequest{Subject: authzen.Subject{ID: tc.subject}, Action: &authzen.Action{Name: tc.role}, Resource: authzen.Resource{Type: "jwk", Key: []any{tc.key}}})
			require.NoError(t, err)
			require.False(t, resp.Decision)
		})
	}
}

func TestWhitelistExplicitEndpointFailureDoesNotDiscover(t *testing.T) {
	var fallbackCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/missing" {
			fallbackCalls.Add(1)
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	entity := "https://verifier.example.test"
	for _, tc := range []struct {
		name, endpoint string
		allowHTTP      bool
	}{
		{"empty", "", true},
		{"malformed", ":bad-url", true},
		{"missing", server.URL + "/missing", true},
		{"HTTP requires opt in", server.URL + "/jwks", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := NewWhitelistRegistry(WithWhitelistConfig(WhitelistConfig{Verifiers: []string{entity}, AllowHTTP: tc.allowHTTP, JWKSEndpoints: map[string]string{entity: tc.endpoint}, JWKSEndpointPattern: server.URL + "/fallback"}))
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, _, err := reg.fetchEntityKeys(ctx, entity)
			require.Error(t, err)
			require.Zero(t, fallbackCalls.Load())
		})
	}
}
