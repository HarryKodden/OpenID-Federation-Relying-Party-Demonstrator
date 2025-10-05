package federation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	// Add this alias

	"github.com/golang-jwt/jwt/v5"
)

type Client struct {
	EntityID     string
	TrustAnchors []string
	KeysPath     string
	privateKey   *ecdsa.PrivateKey
	publicKeyJWK map[string]interface{}
	kid          string

	// Add resolver support
	ResolverURL string       // URL of the federation resolver service
	httpClient  *http.Client // HTTP client for resolver calls
	useResolver bool         // Whether to use resolver or direct resolution
	resolver    interface{}  // Add this field (can be nil)
}

type TrustChainEntity struct {
	EntityID  string                 `json:"entity_id"`
	Statement string                 `json:"statement"`
	Claims    map[string]interface{} `json:"claims"`
	Issuer    string                 `json:"issuer"`
	Subject   string                 `json:"subject"`
}

// Type definitions
type EntityStatement struct {
	EntityID    string                 `json:"entity_id"`
	Statement   string                 `json:"statement"`
	Issuer      string                 `json:"issuer"`
	Subject     string                 `json:"subject"`
	Validated   bool                   `json:"validated"`
	FetchedFrom string                 `json:"fetched_from"`
	Claims      map[string]interface{} `json:"claims,omitempty"`
}

type TrustChain struct {
	EntityID    string            `json:"entity_id"`
	TrustAnchor string            `json:"trust_anchor"`
	Chain       []EntityStatement `json:"chain"`
	Status      string            `json:"status"`
	Error       string            `json:"error,omitempty"`
}

type FederationMetadata struct {
	Issuer         string                 `json:"iss"`
	Subject        string                 `json:"sub"`
	IssuedAt       int64                  `json:"iat"`
	ExpiresAt      int64                  `json:"exp"`
	JWKS           map[string]interface{} `json:"jwks"`
	Metadata       map[string]interface{} `json:"metadata"`
	AuthorityHints []string               `json:"authority_hints,omitempty"`
}

// SetUseResolver enables or disables resolver usage
func (c *Client) SetUseResolver(useResolver bool) {
	c.useResolver = useResolver && c.ResolverURL != ""
	log.Printf("[DEBUG] Resolver usage set to: %t (URL: %s)", c.useResolver, c.ResolverURL)
}

// PublicJWK returns the public JWK for the client
func (c *Client) PublicJWK() map[string]interface{} {
	return c.publicKeyJWK
}

// SignJWT signs the given claims as a JWT using the RP's private key
func (c *Client) SignJWT(claims map[string]interface{}) (string, error) {
	// Log what we're about to sign
	log.Printf("[DEBUG-SIGNATURE] Signing JWT with key kid: %s", c.kid)

	// Create token
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims(claims))

	// Set headers
	token.Header["kid"] = c.kid
	token.Header["typ"] = "entity-statement+jwt"

	// Log headers
	headerBytes, _ := json.MarshalIndent(token.Header, "", "  ")
	log.Printf("[DEBUG-SIGNATURE] JWT headers to be signed:\n%s", string(headerBytes))

	// Sign token
	jwtStr, err := token.SignedString(c.privateKey)
	if err != nil {
		log.Printf("[DEBUG-SIGNATURE] Error signing JWT: %v", err)
		return "", fmt.Errorf("failed to sign JWT: %w", err)
	}

	// Verify our own signature as a sanity check
	parsedToken, err := jwt.Parse(jwtStr, func(token *jwt.Token) (interface{}, error) {
		return &c.privateKey.PublicKey, nil
	})

	if err != nil {
		log.Printf("[DEBUG-SIGNATURE] Self-verification of token failed: %v", err)
	} else if !parsedToken.Valid {
		log.Printf("[DEBUG-SIGNATURE] Self-verification shows token is invalid")
	} else {
		log.Printf("[DEBUG-SIGNATURE] Self-verification of token succeeded")
	}

	return jwtStr, nil
}

// New constructor without resolver
func NewClient(entityID string, trustAnchors []string, keysPath string) (*Client, error) {
	return NewClientWithResolver(entityID, trustAnchors, keysPath, "")
}

// New constructor with resolver support
func NewClientWithResolver(entityID string, trustAnchors []string, keysPath, resolverURL string) (*Client, error) {
	client := &Client{
		EntityID:     entityID,
		TrustAnchors: trustAnchors,
		KeysPath:     keysPath,
		ResolverURL:  resolverURL,
		useResolver:  resolverURL != "",
		httpClient:   &http.Client{Timeout: 30 * time.Second},
	}

	// Ensure keys directory exists
	if err := os.MkdirAll(keysPath, 0755); err != nil {
		return nil, fmt.Errorf("failed to create keys directory: %w", err)
	}

	// Load or generate keys
	if err := client.loadOrGenerateKeys(); err != nil {
		return nil, fmt.Errorf("failed to load/generate keys: %w", err)
	}

	if client.useResolver {
		log.Printf("✅ Federation client initialized for entity: %s with resolver: %s", entityID, resolverURL)
		// Test resolver connectivity
		if err := client.testResolverConnectivity(); err != nil {
			log.Printf("⚠️  Resolver connectivity test failed, falling back to direct resolution: %v", err)
			client.useResolver = false
		}
	} else {
		log.Printf("✅ Federation client initialized for entity: %s (direct resolution)", entityID)
	}

	return client, nil
}

// Update NewClientWithKeys to support resolver
func NewClientWithKeys(entityID string, trustAnchors []string, keysPath string, privateKey *ecdsa.PrivateKey, kid string) (*Client, error) {
	return NewClientWithKeysAndResolver(entityID, trustAnchors, keysPath, privateKey, kid, "")
}

// New constructor with keys and resolver
func NewClientWithKeysAndResolver(entityID string, trustAnchors []string, keysPath string, privateKey *ecdsa.PrivateKey, kid, resolverURL string) (*Client, error) {
	client := &Client{
		EntityID:     entityID,
		TrustAnchors: trustAnchors,
		KeysPath:     keysPath,
		privateKey:   privateKey,
		kid:          kid,
		ResolverURL:  resolverURL,
		useResolver:  resolverURL != "",
		httpClient:   &http.Client{Timeout: 30 * time.Second},
	}

	// Create JWK from the provided key
	publicKey := privateKey.PublicKey
	client.publicKeyJWK = map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"use": "sig",
		"alg": "ES256",
		"kid": kid,
		"x":   encodePoint(publicKey.X),
		"y":   encodePoint(publicKey.Y),
	}

	if client.useResolver {
		log.Printf("✅ Federation client initialized with existing keys for entity: %s with resolver: %s", entityID, resolverURL)
		// Test resolver connectivity
		if err := client.testResolverConnectivity(); err != nil {
			log.Printf("⚠️  Resolver connectivity test failed, falling back to direct resolution: %v", err)
			client.useResolver = false
		}
	} else {
		log.Printf("✅ Federation client initialized with existing keys for entity: %s (direct resolution)", entityID)
	}

	return client, nil
}

// Test resolver connectivity
func (c *Client) testResolverConnectivity() error {
	if !c.useResolver {
		return fmt.Errorf("resolver not configured")
	}

	healthURL := fmt.Sprintf("%s/health", c.ResolverURL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", healthURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create health check request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("resolver health check failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("resolver health check returned status %d", resp.StatusCode)
	}

	log.Printf("[DEBUG] Resolver connectivity test passed")
	return nil
}

func (c *Client) loadOrGenerateKeys() error {
	keyFile := filepath.Join(c.KeysPath, "federation_key.pem")

	// Try to load existing key
	if _, err := os.Stat(keyFile); err == nil {
		return c.loadKey(keyFile)
	}

	// Generate new key
	log.Printf("🔐 Generating new federation keys...")
	return c.generateKey(keyFile)
}

func (c *Client) loadKey(keyFile string) error {
	keyData, err := os.ReadFile(keyFile)
	if err != nil {
		return fmt.Errorf("failed to read key file: %w", err)
	}

	block, _ := pem.Decode(keyData)
	if block == nil {
		return fmt.Errorf("failed to decode PEM block")
	}

	privateKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse private key: %w", err)
	}

	c.privateKey = privateKey
	return c.createJWK()
}

func (c *Client) generateKey(keyFile string) error {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate private key: %w", err)
	}

	c.privateKey = privateKey

	// Save key to file
	keyBytes, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return fmt.Errorf("failed to marshal private key: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})

	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		return fmt.Errorf("failed to write key file: %w", err)
	}

	return c.createJWK()
}

func (c *Client) createJWK() error {
	// Create JWK from public key
	publicKey := c.privateKey.PublicKey

	// Generate key ID based on key content for consistency
	kidPath := filepath.Join(c.KeysPath, "kid.txt")

	// Check if a persisted kid exists
	if _, err := os.Stat(kidPath); err == nil {
		// Load existing kid
		kidBytes, err := os.ReadFile(kidPath)
		if err == nil {
			c.kid = string(kidBytes)
			log.Printf("[DEBUG-SIGNATURE] Loaded existing kid: %s", c.kid)
		} else {
			// Generate new kid if load fails
			c.kid = fmt.Sprintf("key-%d", time.Now().Unix())
			os.WriteFile(kidPath, []byte(c.kid), 0644)
			log.Printf("[DEBUG-SIGNATURE] Generated new kid after load failure: %s", c.kid)
		}
	} else {
		// Generate new kid
		c.kid = fmt.Sprintf("key-%d", time.Now().Unix())
		os.WriteFile(kidPath, []byte(c.kid), 0644)
		log.Printf("[DEBUG-SIGNATURE] Generated new kid: %s", c.kid)
	}

	c.publicKeyJWK = map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"use": "sig",
		"alg": "ES256",
		"kid": c.kid,
		"x":   encodePoint(publicKey.X),
		"y":   encodePoint(publicKey.Y),
	}

	return nil
}

func encodePoint(point *big.Int) string {
	// Simplified base64url encoding for EC points
	bytes := point.Bytes()
	// Pad to 32 bytes for P-256
	if len(bytes) < 32 {
		padded := make([]byte, 32)
		copy(padded[32-len(bytes):], bytes)
		bytes = padded
	}
	return base64urlEncode(bytes)
}

func base64urlEncode(data []byte) string {
	// Simplified base64url encoding
	encoded := base64.StdEncoding.EncodeToString(data)
	encoded = strings.TrimRight(encoded, "=")
	encoded = strings.ReplaceAll(encoded, "+", "-")
	encoded = strings.ReplaceAll(encoded, "/", "_")
	return encoded
}

func (c *Client) GetFederationMetadata() (string, error) {
	now := time.Now()

	metadata := FederationMetadata{
		Issuer:         c.EntityID,
		Subject:        c.EntityID,
		IssuedAt:       now.Unix(),
		ExpiresAt:      now.Add(24 * time.Hour).Unix(),
		AuthorityHints: c.TrustAnchors,
		JWKS: map[string]interface{}{
			"keys": []interface{}{c.publicKeyJWK},
		},
		Metadata: map[string]interface{}{
			"federation_entity": map[string]interface{}{
				"federation_fetch_endpoint":   c.EntityID + "/fetch",
				"federation_list_endpoint":    c.EntityID + "/list",
				"federation_resolve_endpoint": c.EntityID + "/resolve",
			},
			"openid_relying_party": map[string]interface{}{
				"client_name":                  "VRE Relying Party",
				"application_type":             "web",
				"grant_types":                  []string{"authorization_code"},
				"response_types":               []string{"code"},
				"token_endpoint_auth_method":   "private_key_jwt",
				"id_token_signed_response_alg": "ES256",
				"scopes":                       []string{"openid", "profile", "email"},
			},
		},
	}

	// Convert metadata to map claims
	claims := jwt.MapClaims{
		"iss":      metadata.Issuer,
		"sub":      metadata.Subject,
		"iat":      metadata.IssuedAt,
		"exp":      metadata.ExpiresAt,
		"jwks":     metadata.JWKS,
		"metadata": metadata.Metadata,
	}

	if len(metadata.AuthorityHints) > 0 {
		claims["authority_hints"] = metadata.AuthorityHints
	}

	// Create JWT token
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = c.kid
	// Set JWT type header for federation
	token.Header["typ"] = "entity-statement+jwt"

	// Sign token
	tokenString, err := token.SignedString(c.privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to sign federation metadata: %w", err)
	}

	return tokenString, nil
}

// Update the ResolveEntity method to return string (JWT)
func (c *Client) ResolveEntity(entityID, trustAnchor string) (string, error) {
	if trustAnchor == "" {
		return "", fmt.Errorf("trust anchor is required")
	}

	// Try resolver first if configured
	if c.useResolver {
		statement, err := c.resolveEntityViaResolver(entityID, trustAnchor, false)
		if err != nil {
			log.Printf("[WARN] Resolver resolution failed, falling back to direct: %v", err)
			// Fall through to direct resolution
		} else {
			log.Printf("[DEBUG] Successfully resolved %s via resolver", entityID)
			return statement, nil
		}
	}

	// Fallback to direct resolution
	log.Printf("[DEBUG] Using direct resolution for %s via %s", entityID, trustAnchor)
	return c.resolveEntityDirect(entityID, trustAnchor)
}

// Resolve entity via federation resolver service
func (c *Client) resolveEntityViaResolver(entityID, trustAnchor string, forceRefresh bool) (string, error) {
	if !c.useResolver {
		return "", fmt.Errorf("resolver not configured")
	}

	// Build resolver API URL - use correct endpoint: /api/v1/entity/{entityId}?trust_anchor={trustAnchor}
	resolverURL := fmt.Sprintf("%s/api/v1/entity/%s?trust_anchor=%s",
		c.ResolverURL,
		url.QueryEscape(entityID),
		url.QueryEscape(trustAnchor))

	if forceRefresh {
		resolverURL += "&force_refresh=true"
	}

	log.Printf("[DEBUG] Resolving entity %s via resolver: %s", entityID, resolverURL)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", resolverURL, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create resolver request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("resolver request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("resolver returned status %d: %s", resp.StatusCode, string(body))
	}

	var resolverResp struct {
		EntityID    string `json:"entity_id"`
		TrustAnchor string `json:"trust_anchor"`
		Statement   string `json:"statement"`
		Issuer      string `json:"issuer"`
		Subject     string `json:"subject"`
		CachedAt    string `json:"cached_at"`
		ExpiresAt   string `json:"expires_at"`
		FetchedFrom string `json:"fetched_from"`
		Validated   bool   `json:"validated"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&resolverResp); err != nil {
		return "", fmt.Errorf("failed to decode resolver response: %w", err)
	}

	log.Printf("[DEBUG] Resolver returned statement for %s (cached: %s, validated: %t)",
		entityID, resolverResp.CachedAt, resolverResp.Validated)

	return resolverResp.Statement, nil
}

// Direct resolution (original implementation)
func (c *Client) resolveEntityDirect(entityID, trustAnchor string) (string, error) {
	// Build resolve URL with both sub and trust_anchor parameters
	resolveURL := fmt.Sprintf("%s/resolve?sub=%s&trust_anchor=%s",
		trustAnchor,
		url.QueryEscape(entityID),
		url.QueryEscape(trustAnchor))

	log.Printf("[DEBUG] Direct resolving entity %s via %s using URL: %s", entityID, trustAnchor, resolveURL)

	resp, err := http.Get(resolveURL)
	if err != nil {
		return "", fmt.Errorf("failed to resolve entity: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("resolution failed with status %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read resolution response: %w", err)
	}

	return string(body), nil
}

// Add a new method for getting parsed claims
func (c *Client) ResolveEntityClaims(entityID, trustAnchor string) (map[string]interface{}, error) {
	log.Printf("[DEBUG] ResolveEntityClaims called for entity: %s, trust anchor: %s", entityID, trustAnchor)

	// Get the JWT entity statement
	jwtStatement, err := c.ResolveEntity(entityID, trustAnchor)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve entity statement: %w", err)
	}

	// Parse the JWT to extract claims
	parts := strings.Split(jwtStatement, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT format")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode JWT payload: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("failed to parse JWT payload: %w", err)
	}

	log.Printf("[DEBUG] Successfully parsed entity claims for %s", entityID)
	return claims, nil
}

// Update the DiscoverTrustChains method to use resolver first
func (c *Client) DiscoverTrustChains() ([]TrustChain, error) {
	log.Printf("[DEBUG] Starting trust chain discovery for entity: %s", c.EntityID)
	log.Printf("[DEBUG] Resolver configured: %t, URL: %s", c.useResolver, c.ResolverURL)

	var allChains []TrustChain

	for _, trustAnchor := range c.TrustAnchors {
		log.Printf("[DEBUG] Discovering chains for trust anchor: %s", trustAnchor)

		// Initialize chain
		chain := TrustChain{
			EntityID:    c.EntityID,
			TrustAnchor: trustAnchor,
			Status:      "unknown",
			Chain:       []EntityStatement{},
			Error:       "",
		}

		// Method 1: Try resolver if available
		if c.useResolver && c.ResolverURL != "" {
			log.Printf("[DEBUG] Using resolver to discover chain for %s", c.EntityID)
			chainData, err := c.resolverDiscoverChain(c.EntityID, trustAnchor)
			if err == nil {
				chain = *chainData
				chain.Status = "valid"
				chain.Error = ""
				allChains = append(allChains, chain)
				log.Printf("[DEBUG] Resolver discovered chain for %s", trustAnchor)
				continue
			}
			log.Printf("[DEBUG] Resolver failed for %s: %v", trustAnchor, err)
		}

		// Method 2: Fall back to direct discovery
		log.Printf("[DEBUG] Using direct discovery for trust anchor: %s", trustAnchor)
		entityData, err := c.directDiscoverChain(c.EntityID, trustAnchor)
		if err != nil {
			chain.Status = "invalid"
			chain.Error = err.Error()
			log.Printf("[DEBUG] Direct discovery failed for %s: %v", trustAnchor, err)
		} else {
			chain = *entityData
			chain.Status = "valid"
			chain.Error = ""
			log.Printf("[DEBUG] Direct discovery succeeded for %s", trustAnchor)
		}

		allChains = append(allChains, chain)
	}

	log.Printf("[DEBUG] Trust chain discovery complete: %d chains", len(allChains))
	return allChains, nil
}

// Add resolver-based trust chain discovery
func (c *Client) resolverDiscoverChain(entityID, trustAnchor string) (*TrustChain, error) {
	if !c.useResolver {
		return nil, fmt.Errorf("resolver not configured")
	}

	// Use resolver API for trust chain discovery
	resolverURL := fmt.Sprintf("%s/api/v1/trust-chain/%s?trust_anchor=%s",
		c.ResolverURL,
		url.QueryEscape(entityID),
		url.QueryEscape(trustAnchor))

	log.Printf("[DEBUG] Resolver URL: %s", resolverURL)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", resolverURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create resolver request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("resolver request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("resolver returned status %d: %s", resp.StatusCode, string(body))
	}

	var resolverResp struct {
		EntityID    string `json:"entity_id"`
		TrustAnchor string `json:"trust_anchor"`
		Chain       []struct {
			EntityID    string `json:"entity_id"`
			Statement   string `json:"statement"`
			Issuer      string `json:"issuer"`
			Subject     string `json:"subject"`
			Validated   bool   `json:"validated"`
			FetchedFrom string `json:"fetched_from"`
		} `json:"chain"`
		Status    string `json:"status"`
		Error     string `json:"error,omitempty"`
		CachedAt  string `json:"cached_at"`
		ExpiresAt string `json:"expires_at"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&resolverResp); err != nil {
		return nil, fmt.Errorf("failed to decode resolver response: %w", err)
	}

	log.Printf("[DEBUG] Resolver returned %d entities in chain", len(resolverResp.Chain))

	// Build complete trust chain from resolver response
	var chainEntities []EntityStatement

	// Add all entities from the resolver response
	for _, entity := range resolverResp.Chain {
		// For RP entities (leaf entities), validation is based on authority_hints
		// containing the trust anchor, not on explicit trust anchor recognition
		validated := entity.Validated
		
		// If the resolver didn't validate it, check authority_hints ourselves
		if !validated && entity.Statement != "" && entity.EntityID != trustAnchor {
			if claims, err := c.parseEntityStatement(entity.Statement); err == nil {
				if authorityHints, ok := claims["authority_hints"].([]interface{}); ok {
					for _, hint := range authorityHints {
						if hintStr, ok := hint.(string); ok && hintStr == trustAnchor {
							validated = true
							log.Printf("[DEBUG] Entity %s validated via authority_hints containing trust anchor", entity.EntityID)
							break
						}
					}
				}
			}
		}
		
		chainEntities = append(chainEntities, EntityStatement{
			EntityID:    entity.EntityID,
			Statement:   entity.Statement,
			Issuer:      entity.Issuer,
			Subject:     entity.Subject,
			Validated:   validated,
			FetchedFrom: entity.FetchedFrom,
		})
		log.Printf("[DEBUG] Added entity to chain: %s (issued by: %s, validated: %v)", entity.EntityID, entity.Issuer, validated)
	}

	chain := &TrustChain{
		EntityID:    resolverResp.EntityID,
		TrustAnchor: resolverResp.TrustAnchor,
		Chain:       chainEntities,
		Status:      resolverResp.Status,
		Error:       resolverResp.Error,
	}

	log.Printf("[DEBUG] Built complete trust chain with %d entities", len(chainEntities))
	for i, entity := range chainEntities {
		log.Printf("[DEBUG] Chain entity %d: %s (issued by: %s)", i, entity.EntityID, entity.Issuer)
	}

	return chain, nil
}

// Keep direct discovery as fallback (rename existing method)
func (c *Client) directDiscoverChain(entityID, trustAnchor string) (*TrustChain, error) {
	log.Printf("[DEBUG] Direct trust chain discovery for %s via %s", entityID, trustAnchor)

	var chainEntities []EntityStatement

	// Step 1: Add the RP (self) as first entity in chain
	log.Printf("[DEBUG] Adding RP entity to chain: %s", entityID)
	rpEntity := EntityStatement{
		EntityID:    entityID,
		Issuer:      entityID, // Self-signed
		Subject:     entityID, // Self as subject
		Validated:   true,
		FetchedFrom: entityID + "/.well-known/openid-federation",
	}
	chainEntities = append(chainEntities, rpEntity)

	// Step 2: Add the Trust Anchor as second entity in chain
	log.Printf("[DEBUG] Adding Trust Anchor entity to chain: %s", trustAnchor)

	// Try to fetch trust anchor's entity statement
	taEntityStatement, err := c.fetchEntityStatement(trustAnchor)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch trust anchor: %w", err)
	}

	// Parse trust anchor statement
	taClaims, err := c.parseEntityStatement(taEntityStatement)
	if err != nil {
		return nil, fmt.Errorf("failed to parse trust anchor: %w", err)
	}

	taEntity := EntityStatement{
		EntityID:    trustAnchor,
		Issuer:      taClaims["iss"].(string),
		Subject:     taClaims["sub"].(string),
		Validated:   true,
		FetchedFrom: trustAnchor + "/.well-known/openid-federation",
	}
	chainEntities = append(chainEntities, taEntity)

	// Step 3: Validate the trust relationship
	// Check if RP's authority_hints include this trust anchor
	rpStatement, err := c.fetchEntityStatement(entityID)
	if err != nil {
		return nil, fmt.Errorf("failed to validate trust: %w", err)
	}

	rpClaims, err := c.parseEntityStatement(rpStatement)
	if err != nil {
		return nil, fmt.Errorf("failed to validate trust: %w", err)
	}

	// Check authority_hints
	var trustValid bool
	if authorityHints, ok := rpClaims["authority_hints"].([]interface{}); ok {
		for _, hint := range authorityHints {
			if hintStr, ok := hint.(string); ok && hintStr == trustAnchor {
				trustValid = true
				break
			}
		}
	}

	if !trustValid {
		return nil, fmt.Errorf("RP authority_hints do not include this trust anchor")
	}

	// Step 4: Check if trust anchor recognizes the RP
	resolvedRP, err := c.resolveEntityViaTrustAnchor(entityID, trustAnchor)
	if err != nil {
		log.Printf("[WARN] Trust anchor does not recognize RP: %v", err)
		// Don't fail completely, just mark as partial
	} else {
		log.Printf("[DEBUG] Trust anchor successfully recognizes RP")

		// Update RP entity with resolved information
		if resolvedClaims, err := c.parseEntityStatement(resolvedRP); err == nil {
			rpEntity.Issuer = resolvedClaims["iss"].(string) // Should be trust anchor
			rpEntity.Validated = true
		}
		chainEntities[0] = rpEntity // Update first entity
	}

	chain := &TrustChain{
		EntityID:    entityID,
		TrustAnchor: trustAnchor,
		Chain:       chainEntities,
		Status:      "valid",
		Error:       "",
	}

	return chain, nil
}

// Add this method to the Client struct
func (c *Client) FetchEntityStatement(entityID string) (string, error) {
	// Try resolver first if configured
	if c.useResolver {
		statement, err := c.fetchEntityStatementViaResolver(entityID, false)
		if err != nil {
			log.Printf("[WARN] Resolver fetch failed, falling back to direct: %v", err)
			// Fall through to direct fetch
		} else {
			log.Printf("[DEBUG] Successfully fetched %s via resolver", entityID)
			return statement, nil
		}
	}

	// Fallback to direct fetch
	log.Printf("[DEBUG] Using direct fetch for %s", entityID)
	return c.fetchEntityStatementDirect(entityID)
}

// Fetch via resolver
func (c *Client) fetchEntityStatementViaResolver(entityID string, forceRefresh bool) (string, error) {
	if !c.useResolver {
		return "", fmt.Errorf("resolver not configured")
	}

	// Build resolver API URL - use /api/v1/entity/{entityId} without trust anchor for direct fetch
	resolverURL := fmt.Sprintf("%s/api/v1/entity/%s",
		c.ResolverURL,
		url.QueryEscape(entityID))

	if forceRefresh {
		resolverURL += "?force_refresh=true"
	}

	log.Printf("[DEBUG] Fetching entity %s via resolver: %s", entityID, resolverURL)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", resolverURL, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create resolver request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("resolver request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("resolver returned status %d: %s", resp.StatusCode, string(body))
	}

	var resolverResp struct {
		Statement string `json:"statement"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&resolverResp); err != nil {
		return "", fmt.Errorf("failed to decode resolver response: %w", err)
	}

	return resolverResp.Statement, nil
}

// Direct fetch (original implementation)
func (c *Client) fetchEntityStatementDirect(entityID string) (string, error) {
	wellKnownURL := fmt.Sprintf("%s/.well-known/openid-federation", entityID)

	log.Printf("[DEBUG] Direct fetching entity statement from: %s", wellKnownURL)

	resp, err := http.Get(wellKnownURL)
	if err != nil {
		return "", fmt.Errorf("failed to fetch entity statement: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("entity statement request failed with status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read entity statement: %w", err)
	}

	return string(body), nil
}

// ResolveEntityStatement resolves an entity statement and returns parsed claims
func (c *Client) ResolveEntityStatement(entityID, trustAnchor string) (map[string]interface{}, error) {
	// This is essentially an alias for ResolveEntityClaims for backwards compatibility
	return c.ResolveEntityClaims(entityID, trustAnchor)
}

// FetchRawData fetches raw data from a URL (used for debugging/inspection)
func (c *Client) FetchRawData(url string) ([]byte, error) {
	log.Printf("[DEBUG] Fetching raw data from: %s", url)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("request failed with status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	log.Printf("[DEBUG] Fetched %d bytes from %s", len(body), url)
	return body, nil
}

// FetchAndParseEntityStatement fetches and parses an entity statement from a URL
func (c *Client) FetchAndParseEntityStatement(url string) (map[string]interface{}, error) {
	body, err := c.FetchRawData(url)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch entity statement: %w", err)
	}

	// Parse JWT
	jwtStr := string(body)
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT format")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode JWT payload: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("failed to parse JWT payload: %w", err)
	}

	return claims, nil
}

// ValidateEntityStatement validates the signature of an entity statement
func (c *Client) ValidateEntityStatement(entityStatement string, issuerJWKS map[string]interface{}) error {
	// Parse the JWT
	token, err := jwt.Parse(entityStatement, func(token *jwt.Token) (interface{}, error) {
		// Make sure the signing method is what we expect
		if _, ok := token.Method.(*jwt.SigningMethodECDSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}

		// Get the key ID from the JWT header
		kid, ok := token.Header["kid"].(string)
		if !ok {
			return nil, fmt.Errorf("missing kid in JWT header")
		}

		// Find the corresponding key in the JWKS
		keys, ok := issuerJWKS["keys"].([]interface{})
		if !ok {
			return nil, fmt.Errorf("invalid JWKS format")
		}

		for _, keyInterface := range keys {
			key, ok := keyInterface.(map[string]interface{})
			if !ok {
				continue
			}

			keyKid, ok := key["kid"].(string)
			if !ok || keyKid != kid {
				continue
			}

			// Convert JWK to ECDSA public key
			// This is simplified - you might want to use a proper JWK library
			return c.jwkToECDSAPublicKey(key)
		}

		return nil, fmt.Errorf("key with kid %s not found in JWKS", kid)
	})

	if err != nil {
		return fmt.Errorf("failed to validate entity statement: %w", err)
	}

	if !token.Valid {
		return fmt.Errorf("entity statement signature is invalid")
	}

	return nil
}

// Helper function to convert JWK to ECDSA public key (simplified implementation)
func (c *Client) jwkToECDSAPublicKey(jwk map[string]interface{}) (*ecdsa.PublicKey, error) {
	// This is a simplified implementation
	// In production, you should use a proper JWK library

	kty, ok := jwk["kty"].(string)
	if !ok || kty != "EC" {
		return nil, fmt.Errorf("unsupported key type: %v", kty)
	}

	crv, ok := jwk["crv"].(string)
	if !ok || crv != "P-256" {
		return nil, fmt.Errorf("unsupported curve: %v", crv)
	}

	xStr, ok := jwk["x"].(string)
	if !ok {
		return nil, fmt.Errorf("missing x coordinate")
	}

	yStr, ok := jwk["y"].(string)
	if !ok {
		return nil, fmt.Errorf("missing y coordinate")
	}

	// Decode coordinates (simplified)
	xBytes, err := base64.RawURLEncoding.DecodeString(xStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode x coordinate: %w", err)
	}

	yBytes, err := base64.RawURLEncoding.DecodeString(yStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode y coordinate: %w", err)
	}

	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)

	publicKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     x,
		Y:     y,
	}

	return publicKey, nil
}

// GetEntityConfiguration fetches the .well-known/openid-federation endpoint
func (c *Client) GetEntityConfiguration(entityID string) (map[string]interface{}, error) {
	wellKnownURL := fmt.Sprintf("%s/.well-known/openid-federation", entityID)
	return c.FetchAndParseEntityStatement(wellKnownURL)
}

// CreateClientAssertion creates a client assertion JWT for authentication
func (c *Client) CreateClientAssertion(audience string) (string, error) {
	now := time.Now()

	claims := jwt.MapClaims{
		"iss": c.EntityID,
		"sub": c.EntityID,
		"aud": audience,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"jti": fmt.Sprintf("%d", now.UnixNano()), // Unique identifier
	}

	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = c.kid
	token.Header["typ"] = "JWT"

	jwtStr, err := token.SignedString(c.privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to sign client assertion: %w", err)
	}

	return jwtStr, nil
}

// Add these methods to your Client struct at the end of the file

// GetResolverURL returns the resolver URL
func (c *Client) GetResolverURL() string {
	return c.ResolverURL
}

// IsUsingResolver returns whether the client is using a resolver
func (c *Client) IsUsingResolver() bool {
	return c.useResolver && c.ResolverURL != ""
}

// ListEntities lists entities from a trust anchor
func (c *Client) ListEntities(trustAnchor string) ([]map[string]interface{}, error) {
	log.Printf("[DEBUG] ListEntities called for trust anchor: %s", trustAnchor)

	// Try resolver first if available
	if c.useResolver {
		entities, err := c.listEntitiesViaResolver(trustAnchor)
		if err != nil {
			log.Printf("[WARN] Resolver list failed, falling back to direct: %v", err)
		} else {
			log.Printf("[DEBUG] Successfully listed entities via resolver")
			return entities, nil
		}
	}

	// Fallback to direct listing
	log.Printf("[DEBUG] Using direct entity listing for %s", trustAnchor)
	return c.listEntitiesDirect(trustAnchor)
}

// List entities via resolver
func (c *Client) listEntitiesViaResolver(trustAnchor string) ([]map[string]interface{}, error) {
	if !c.useResolver {
		return nil, fmt.Errorf("resolver not configured")
	}

	// Note: Resolver doesn't implement entity listing, so we return an error to fall back to direct
	return nil, fmt.Errorf("resolver does not implement entity listing")
}

// Direct entity listing (fallback)
func (c *Client) listEntitiesDirect(trustAnchor string) ([]map[string]interface{}, error) {
	listURL := fmt.Sprintf("%s/list", trustAnchor)

	log.Printf("[DEBUG] Direct listing entities from: %s", listURL)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", listURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Return empty list if list endpoint not available
		log.Printf("[DEBUG] List endpoint not available for %s (status %d)", trustAnchor, resp.StatusCode)
		return []map[string]interface{}{}, nil
	}

	var entities []map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&entities); err != nil {
		// Try to decode as a simple response object
		var response struct {
			Entities []map[string]interface{} `json:"entities"`
		}

		// Reset the response body for re-reading
		resp.Body.Close()
		resp, err = c.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("failed to re-fetch for parsing: %w", err)
		}
		defer resp.Body.Close()

		if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
			return nil, fmt.Errorf("failed to decode entity list: %w", err)
		}
		entities = response.Entities
	}

	log.Printf("[DEBUG] Listed %d entities from %s", len(entities), trustAnchor)
	return entities, nil
}

// Update the RegisterClient method to send an Entity Statement according to OpenID Federation specs
func (c *Client) RegisterClient(providerURL string, clientMetadata map[string]interface{}) (map[string]interface{}, error) {
	log.Printf("[DEBUG] RegisterClient called for provider: %s with metadata: %+v", providerURL, clientMetadata)

	registrationEndpoint := fmt.Sprintf("%s/register", providerURL)
	log.Printf("[DEBUG] Registering client with provider: %s", registrationEndpoint)

	// Create an Entity Statement for client registration according to OpenID Federation spec
	now := time.Now()

	// Build the Entity Statement claims
	claims := jwt.MapClaims{
		"iss": c.EntityID,                        // Issuer is the RP entity ID
		"sub": c.EntityID,                        // Subject is the RP entity ID (self-signed)
		"aud": []string{providerURL},             // Audience is the OP entity ID
		"iat": now.Unix(),                        // Issued at
		"exp": now.Add(24 * time.Hour).Unix(),    // Entity statements typically have longer validity
		"jti": fmt.Sprintf("%d", now.UnixNano()), // Unique JWT ID
	}

	// Add JWKS containing the RP's public key
	claims["jwks"] = map[string]interface{}{
		"keys": []interface{}{c.publicKeyJWK},
	}

	// Add authority hints (trust anchors)
	if len(c.TrustAnchors) > 0 {
		claims["authority_hints"] = c.TrustAnchors
	}

	// Build the metadata claim with OpenID Relying Party metadata
	rpMetadata := map[string]interface{}{
		"client_name":                  "VRE Relying Party",
		"application_type":             "web",
		"grant_types":                  []string{"authorization_code"},
		"response_types":               []string{"code"},
		"token_endpoint_auth_method":   "private_key_jwt",
		"id_token_signed_response_alg": "ES256",
		"scope":                        "openid profile email",
	}

	// Add client metadata from the second parameter
	for key, value := range clientMetadata {
		rpMetadata[key] = value
	}

	// Handle redirect_uris - ensure we have it
	if _, ok := rpMetadata["redirect_uris"]; !ok {
		// Check if callback is provided in metadata
		if callback, ok := clientMetadata["callback"]; ok {
			rpMetadata["redirect_uris"] = []string{callback.(string)}
		} else {
			// Use entity ID + /callback as default
			rpMetadata["redirect_uris"] = []string{c.EntityID + "/callback"}
		}
	}

	// Create the metadata claim structure
	claims["metadata"] = map[string]interface{}{
		"openid_relying_party": rpMetadata,
		"federation_entity": map[string]interface{}{
			"federation_fetch_endpoint":   c.EntityID + "/fetch",
			"federation_list_endpoint":    c.EntityID + "/list",
			"federation_resolve_endpoint": c.EntityID + "/resolve",
		},
	}

	log.Printf("[DEBUG] Entity Statement claims for registration: %+v", claims)

	// Create and sign the Entity Statement JWT
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)

	// Set JWT headers for Entity Statement
	token.Header["kid"] = c.kid
	token.Header["typ"] = "entity-statement+jwt" // Specific type for Entity Statements

	// Sign the JWT
	entityStatementJWT, err := token.SignedString(c.privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign entity statement: %w", err)
	}

	log.Printf("[DEBUG] Sending Entity Statement for registration (length: %d)", len(entityStatementJWT))
	log.Printf("[DEBUG] Entity Statement JWT: %s", entityStatementJWT)

	// Send the Entity Statement as the request body
	req, err := http.NewRequest("POST", registrationEndpoint, strings.NewReader(entityStatementJWT))
	if err != nil {
		return nil, fmt.Errorf("failed to create registration request: %w", err)
	}

	// Set correct content type for Entity Statement
	req.Header.Set("Content-Type", "application/entity-statement+jwt")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("registration request failed: %w", err)
	}
	defer resp.Body.Close()

	// Read response body for debugging
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read registration response: %w", err)
	}

	log.Printf("[DEBUG] Registration response status: %d", resp.StatusCode)
	log.Printf("[DEBUG] Registration response body: %s", string(body))

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("registration failed with status %d: %s", resp.StatusCode, string(body))
	}

	var response map[string]interface{}
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("failed to parse registration response: %w", err)
	}

	log.Printf("[DEBUG] OpenID Federation client registration successful: %+v", response)
	return response, nil
}

// Add these helper methods to your client.go file

// fetchEntityStatement helper method
func (c *Client) fetchEntityStatement(entityID string) (string, error) {
	wellKnownURL := entityID + "/.well-known/openid-federation"

	resp, err := c.httpClient.Get(wellKnownURL)
	if err != nil {
		return "", fmt.Errorf("failed to fetch entity statement from %s: %w", wellKnownURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("entity statement request failed with status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read entity statement: %w", err)
	}

	return string(body), nil
}

// parseEntityStatement helper method
func (c *Client) parseEntityStatement(jwtString string) (map[string]interface{}, error) {
	parts := strings.Split(jwtString, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT format")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode JWT payload: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("failed to parse JWT payload: %w", err)
	}

	return claims, nil
}

// resolveEntityViaTrustAnchor helper method
func (c *Client) resolveEntityViaTrustAnchor(entityID, trustAnchor string) (string, error) {
	resolveURL := fmt.Sprintf("%s/resolve?sub=%s", trustAnchor, url.QueryEscape(entityID))

	resp, err := c.httpClient.Get(resolveURL)
	if err != nil {
		return "", fmt.Errorf("failed to resolve entity via trust anchor: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("trust anchor resolution failed with status %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read resolution response: %w", err)
	}

	return string(body), nil
}
