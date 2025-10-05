package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/vre-org/federation-rp/pkg/federation"
	"github.com/vre-org/federation-rp/pkg/oidc"
	"github.com/vre-org/federation-rp/pkg/metrics"
)

// Configuration structure
type Config struct {
	EntityID         string
	TrustAnchors     []string
	RedirectURI      string
	EntityName       string
	OrganizationName string
	PublicURL        string
	Debug            bool
	KeysPath         string
	DataPath         string
	// Port and SessionSecret now come from environment variables
}

// Provider represents an OpenID provider
type Provider struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Type        string `json:"type"`
	Description string `json:"description"`
	ClientID    string `json:"-"`
}

// In-memory storage
var (
	config        Config
	privateKey    *ecdsa.PrivateKey
	publicKey     *ecdsa.PublicKey
	jwks          map[string]interface{}
	kid           string
	port          string
	sessionSecret string
	fedClient     *federation.Client
	oidcClient    *oidc.Client
)

// Initialize the RP configuration
func initConfig() error {
	// Load configuration from environment variables
	config.EntityID = getEnvWithDefault("ENTITY_ID", "https://test-rp.demo-federation.orb.local")
	config.TrustAnchors = getEnvSlice("TRUST_ANCHORS", []string{"https://test-op.demo-federation.orb.local"})
	config.RedirectURI = getEnvWithDefault("REDIRECT_URI", "https://test-rp.demo-federation.orb.local/callback")
	config.EntityName = getEnvWithDefault("ENTITY_NAME", "Demo Relying Party")
	config.OrganizationName = getEnvWithDefault("ORGANIZATION_NAME", "Example Organization")
	config.PublicURL = getEnvWithDefault("PUBLIC_URL", "https://test-rp.demo-federation.orb.local")
	config.Debug = getEnvBoolWithDefault("DEBUG", false)
	config.KeysPath = getEnvWithDefault("KEYS_PATH", "./keys")
	config.DataPath = getEnvWithDefault("DATA_PATH", "./data")

	// Get port from environment variable with fallback
	port = os.Getenv("PORT")
	if port == "" {
		port = "8080" // Default port
	}

	// Get session secret from environment variable
	sessionSecret = os.Getenv("SESSION_SECRET")
	if sessionSecret == "" {
		log.Println("WARNING: SESSION_SECRET not set, using insecure default")
		sessionSecret = "insecure-default-change-me"
	}

	// Create necessary directories
	if err := os.MkdirAll(config.KeysPath, 0755); err != nil {
		return fmt.Errorf("failed to create keys directory: %w", err)
	}

	if err := os.MkdirAll(config.DataPath, 0755); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}

	return nil
}

// Helper functions for environment variable parsing
func getEnvWithDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvSlice(key string, defaultValues []string) []string {
	if value := os.Getenv(key); value != "" {
		if value == "" {
			return []string{}
		}
		return strings.Split(value, ",")
	}
	return defaultValues
}

func getEnvBoolWithDefault(key string, defaultValue bool) bool {
	if value := os.Getenv(key); value != "" {
		if boolValue, err := strconv.ParseBool(value); err == nil {
			return boolValue
		}
	}
	return defaultValue
}

// Initialize federation clients
func initClients() error {
	var err error

	// Get resolver URL from environment variable
	resolverURL := os.Getenv("FEDERATION_RESOLVER_URL")
	if resolverURL != "" {
		log.Printf("[DEBUG] Federation resolver configured: %s", resolverURL)
	} else {
		log.Printf("[DEBUG] No federation resolver configured, using direct resolution")
	}

	// Initialize federation client with resolver support
	fedClient, err = federation.NewClientWithKeysAndResolver(
		config.EntityID,
		config.TrustAnchors,
		config.KeysPath,
		privateKey,  // Use the same private key
		kid,         // Use the same kid
		resolverURL, // Pass resolver URL from environment
	)
	if err != nil {
		return fmt.Errorf("failed to create federation client: %w", err)
	}

	if fedClient.IsUsingResolver() {
		log.Printf("[INFO] ✅ Federation client using resolver: %s", fedClient.GetResolverURL())
	} else {
		log.Printf("[INFO] ✅ Federation client using direct resolution")
	}

	// Initialize OIDC client
	var oidcErr error
	oidcClient, oidcErr = oidc.NewClient(config.RedirectURI, sessionSecret)
	if oidcErr != nil {
		return fmt.Errorf("failed to create OIDC client: %w", oidcErr)
	}

	// Register RP with resolver for discoverability
	if fedClient.IsUsingResolver() {
		if err := registerWithResolver(); err != nil {
			log.Printf("[WARN] Failed to register with resolver: %v", err)
			// Don't fail startup, just warn
		} else {
			log.Printf("[INFO] ✅ Successfully registered with resolver")
		}
	}

	return nil
}

// Initialize or load keys
func initKeys() error {
	privateKeyPath := filepath.Join(config.KeysPath, "private.pem")
	publicKeyPath := filepath.Join(config.KeysPath, "public.pem")

	// Check if keys exist
	if _, err := os.Stat(privateKeyPath); os.IsNotExist(err) {
		// Generate new keys
		log.Printf("Generating new ECDSA key pair")
		var err error
		privateKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return fmt.Errorf("failed to generate private key: %w", err)
		}
		publicKey = &privateKey.PublicKey

		// Save private key
		privateKeyBytes, err := x509.MarshalECPrivateKey(privateKey)
		if err != nil {
			return fmt.Errorf("failed to marshal private key: %w", err)
		}
		privateKeyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "EC PRIVATE KEY",
			Bytes: privateKeyBytes,
		})
		if err := os.WriteFile(privateKeyPath, privateKeyPEM, 0600); err != nil {
			return fmt.Errorf("failed to save private key: %w", err)
		}

		// Save public key
		publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
		if err != nil {
			return fmt.Errorf("failed to marshal public key: %w", err)
		}
		publicKeyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: publicKeyBytes,
		})
		if err := os.WriteFile(publicKeyPath, publicKeyPEM, 0644); err != nil {
			return fmt.Errorf("failed to save public key: %w", err)
		}
	} else {
		// Load existing keys
		log.Printf("Loading existing ECDSA key pair")
		privateKeyPEM, err := os.ReadFile(privateKeyPath)
		if err != nil {
			return fmt.Errorf("failed to read private key: %w", err)
		}
		block, _ := pem.Decode(privateKeyPEM)
		if block == nil {
			return fmt.Errorf("failed to decode private key PEM")
		}
		privateKey, err = x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse private key: %w", err)
		}
		publicKey = &privateKey.PublicKey
	}

	// Store kid persistently to ensure consistency
	kidPath := filepath.Join(config.KeysPath, "kid.txt")

	// Check if a persisted kid exists
	if _, err := os.Stat(kidPath); os.IsNotExist(err) {
		// Generate new kid
		kid = fmt.Sprintf("key-%d", time.Now().Unix())
		if err := os.WriteFile(kidPath, []byte(kid), 0644); err != nil {
			return fmt.Errorf("failed to save key ID: %w", err)
		}
		log.Printf("[DEBUG-SIGNATURE] Generated new kid: %s", kid)
	} else {
		// Load existing kid
		kidBytes, err := os.ReadFile(kidPath)
		if err != nil {
			return fmt.Errorf("failed to read key ID: %w", err)
		}
		kid = string(kidBytes)
		log.Printf("[DEBUG-SIGNATURE] Loaded existing kid: %s", kid)
	}

	// Create JWKS with detailed logging
	log.Printf("[DEBUG-SIGNATURE] Public key X: %x", publicKey.X.Bytes())
	log.Printf("[DEBUG-SIGNATURE] Public key Y: %x", publicKey.Y.Bytes())
	log.Printf("[DEBUG-SIGNATURE] Creating JWKS with kid: %s", kid)

	// Create JWKS
	jwks = map[string]interface{}{
		"keys": []map[string]interface{}{
			{
				"kty": "EC",
				"crv": "P-256",
				"kid": kid,
				"x":   base64.RawURLEncoding.EncodeToString(publicKey.X.Bytes()),
				"y":   base64.RawURLEncoding.EncodeToString(publicKey.Y.Bytes()),
				"use": "sig",
				"alg": "ES256",
			},
		},
	}

	jwksJSON, _ := json.MarshalIndent(jwks, "", "  ")
	log.Printf("[DEBUG-SIGNATURE] JWKS created:\n%s", string(jwksJSON))

	return nil
}

// Register with OpenID provider using the federation client
func registerWithProvider(providerURL string) (string, error) {
	// Use the federation client to resolve the provider
	log.Printf("[DEBUG] Resolving provider %s", providerURL)
	statement, err := fedClient.FetchEntityStatement(providerURL)
	if err != nil {
		return "", fmt.Errorf("failed to resolve entity statement: %w", err)
	}

	// Parse the JWT payload
	parts := strings.Split(statement, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("invalid entity statement format")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("failed to decode payload: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("failed to parse payload: %w", err)
	}

	// Now access the metadata
	metadata, ok := claims["metadata"].(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("metadata not found in entity statement")
	}

	opMetadata, ok := metadata["openid_provider"].(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("openid_provider metadata not found")
	}

	if opMetadata == nil {
		return "", fmt.Errorf("openid_provider metadata is nil")
	}

	// Register with the provider using the federation client (always register)
	log.Printf("[DEBUG] Registering with provider %s", providerURL)
	regRequest := map[string]interface{}{
		"redirect_uris": []string{config.RedirectURI},
		"client_name":   config.EntityName,
	}

	regResponse, err := fedClient.RegisterClient(providerURL, regRequest)
	if err != nil {
		return "", fmt.Errorf("registration failed: %w", err)
	}

	clientID, ok := regResponse["client_id"].(string)
	if !ok || clientID == "" {
		return "", fmt.Errorf("client_id not found in registration response")
	}

	log.Printf("[DEBUG] Registration successful, received client_id: %s", clientID)
	return clientID, nil
}

// Register RP with resolver for discoverability
func registerWithResolver() error {
	log.Printf("[DEBUG] Resolver registration not needed - resolver caches entities on first resolution")

	// The resolver doesn't have a registration endpoint. Instead, entities become
	// discoverable when they are first resolved and cached. The federation list
	// endpoint collects members from cached trust chains.

	// To make the RP discoverable, we just need to ensure its entity statement
	// is resolvable at its .well-known/openid-federation endpoint

	log.Printf("[DEBUG] RP entity ID: %s", config.EntityID)
	log.Printf("[DEBUG] RP federation endpoint: %s/.well-known/openid-federation", config.EntityID)

	return nil
}

// Replace the discoverProviders function around line 320
func discoverProviders() []Provider {
	var providers []Provider

	if fedClient == nil {
		log.Printf("[WARN] Federation client not initialized for provider discovery")
		return providers
	}

	log.Printf("[DEBUG] Discovering providers from %d trust anchors", len(fedClient.TrustAnchors))

	for _, trustAnchor := range fedClient.TrustAnchors {
		log.Printf("[DEBUG] Checking trust anchor: %s", trustAnchor)

		// Method 1: Try to resolve the trust anchor itself as a provider
		providerClaims, err := fedClient.ResolveEntityClaims(trustAnchor, trustAnchor)
		if err != nil {
			log.Printf("[DEBUG] Could not resolve trust anchor %s as provider: %v", trustAnchor, err)
		} else {
			// Check if this trust anchor is also an OpenID Provider
			if metadata, ok := providerClaims["metadata"].(map[string]interface{}); ok {
				if opMetadata, hasOP := metadata["openid_provider"]; hasOP {
					log.Printf("[DEBUG] Trust anchor %s is also an OpenID Provider", trustAnchor)

					provider := Provider{
						Name: trustAnchor,
						URL:  trustAnchor,
					}

					// Extract display name if available
					if opMeta, ok := opMetadata.(map[string]interface{}); ok {
						if displayName, ok := opMeta["display_name"].(string); ok {
							provider.Name = displayName
						}
					}

					providers = append(providers, provider)
					log.Printf("[DEBUG] Added provider: %s (%s)", provider.Name, provider.URL)
				}
			}
		}

		// Method 2: Try to list entities from this trust anchor
		listResult, err := fedClient.ListEntities(trustAnchor)
		if err != nil {
			log.Printf("[DEBUG] Failed to list entities from %s: %v", trustAnchor, err)
			continue
		}

		log.Printf("[DEBUG] Listed %d entities from %s", len(listResult), trustAnchor)

		// Process each entity from the list
		for _, entity := range listResult {
			if entityURL, ok := entity["entity_id"].(string); ok {
				log.Printf("[DEBUG] Checking entity: %s", entityURL)

				// Skip if it's the same as trust anchor (already processed above)
				if entityURL == trustAnchor {
					continue
				}

				// Try to resolve this entity to see if it's an OpenID Provider
				entityClaims, err := fedClient.ResolveEntityClaims(entityURL, trustAnchor)
				if err != nil {
					log.Printf("[DEBUG] Could not resolve entity %s: %v", entityURL, err)
					continue
				}

				// Check if this entity has OpenID Provider metadata
				if metadata, ok := entityClaims["metadata"].(map[string]interface{}); ok {
					if opMetadata, hasOP := metadata["openid_provider"]; hasOP {
						log.Printf("[DEBUG] Entity %s is an OpenID Provider", entityURL)

						provider := Provider{
							Name: entityURL,
							URL:  entityURL,
						}

						// Extract display name if available
						if opMeta, ok := opMetadata.(map[string]interface{}); ok {
							if displayName, ok := opMeta["display_name"].(string); ok {
								provider.Name = displayName
							}
						}

						providers = append(providers, provider)
						log.Printf("[DEBUG] Added provider: %s (%s)", provider.Name, provider.URL)
					}
				}
			}
		}
	}

	log.Printf("[DEBUG] Provider discovery complete: found %d providers", len(providers))
	return providers
}

// Build entity statement
func buildEntityStatement() (string, error) {
	claims := jwt.MapClaims{
		"iss":             config.EntityID,
		"sub":             config.EntityID,
		"iat":             time.Now().Unix(),
		"exp":             time.Now().Add(24 * time.Hour).Unix(),
		"jwks":            jwks,
		"authority_hints": config.TrustAnchors,
		"metadata": map[string]interface{}{
			"federation_entity": map[string]interface{}{
				"federation_fetch_endpoint":   config.EntityID + "/fetch",
				"federation_resolve_endpoint": config.EntityID + "/resolve",
				"jwks_endpoint":               config.EntityID + "/jwks",
			},
			"openid_relying_party": map[string]interface{}{
				"client_name":                config.EntityName,
				"organization_name":          config.OrganizationName,
				"contacts":                   []string{},
				"application_type":           "web",
				"redirect_uris":              []string{config.RedirectURI},
				"response_types":             []string{"code"},
				"grant_types":                []string{"authorization_code"},
				"token_endpoint_auth_method": "client_secret_basic",
				"scope":                      "openid profile email",
			},
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = kid
	token.Header["typ"] = "entity-statement+jwt"
	return token.SignedString(privateKey)
}

// Set up HTTP routes
func setupRoutes(router *gin.Engine) {
	// Add metrics middleware
	router.Use(func(c *gin.Context) {
		start := time.Now()
		metrics.IncrementActiveConnections()
		defer metrics.DecrementActiveConnections()

		c.Next()

		duration := time.Since(start)
		statusCode := c.Writer.Status()
		metrics.RecordHTTPRequest(c.Request.Method, c.FullPath(), statusCode, duration)
	})

	// Health and metrics
	router.GET("/health", healthHandler)
	router.GET("/metrics", metricsHandler)
	// Main page - show list of providers
	router.GET("/", func(c *gin.Context) {
		log.Printf("[DEBUG] Main page requested")

		// Discover providers from trust anchors
		providers := discoverProviders()
		log.Printf("[DEBUG] Discovered %d providers", len(providers))

		// Discover trust chains using federation client
		var trustChains []federation.TrustChain
		if fedClient != nil {
			log.Printf("[DEBUG] Discovering trust chains...")
			chains, err := fedClient.DiscoverTrustChains()
			if err != nil {
				log.Printf("[ERROR] Failed to discover trust chains: %v", err)
				trustChains = []federation.TrustChain{}
			} else {
				trustChains = chains
				log.Printf("[DEBUG] Successfully discovered %d trust chains", len(trustChains))

				// Debug: Print each trust chain and its entities
				for i, chain := range trustChains {
					log.Printf("[DEBUG] Chain %d: Anchor=%s, Status=%s, ChainLength=%d",
						i, chain.TrustAnchor, chain.Status, len(chain.Chain))
					for j, entity := range chain.Chain {
						log.Printf("[DEBUG] Chain %d, Entity %d: ID=%s, Issuer=%s, Subject=%s",
							i, j, entity.EntityID, entity.Issuer, entity.Subject)
					}
				}
			}
		} else {
			log.Printf("[WARN] Federation client not initialized")
			trustChains = []federation.TrustChain{}
		}

		c.HTML(http.StatusOK, "index.html", gin.H{
			"title":        "VRE OIDC Federation RP",
			"providers":    providers,
			"trust_chains": trustChains,
			"entity_id":    config.EntityID,
		})
	})

	// Start login process
	router.GET("/login", func(c *gin.Context) {
		providerURL := c.Query("provider")
		if providerURL == "" {
			c.HTML(http.StatusBadRequest, "error.html", gin.H{
				"error": "Provider parameter is required",
				"title": "Login Error",
			})
			return
		}

		// Register with the provider using federation client (always register)
		clientID, err := registerWithProvider(providerURL)
		if err != nil {
			log.Printf("[ERROR] Registration failed: %v", err)
			c.HTML(http.StatusInternalServerError, "error.html", gin.H{
				"error": fmt.Sprintf("Registration failed: %v", err),
				"title": "Registration Error",
			})
			return
		}

		// Discover provider endpoints using federation client
		statement, err := fedClient.ResolveEntityStatement(providerURL, config.TrustAnchors[0])
		if err != nil {
			c.HTML(http.StatusInternalServerError, "error.html", gin.H{
				"error": fmt.Sprintf("Failed to resolve entity statement: %v", err),
				"title": "Federation Error",
			})
			return
		}

		// Extract authorization_endpoint
		metadata, ok := statement["metadata"].(map[string]interface{})
		if !ok {
			c.HTML(http.StatusInternalServerError, "error.html", gin.H{
				"error": "Metadata not found in entity statement",
				"title": "Federation Error",
			})
			return
		}

		opMetadata, ok := metadata["openid_provider"].(map[string]interface{})
		if !ok {
			c.HTML(http.StatusInternalServerError, "error.html", gin.H{
				"error": "OpenID Provider metadata not found",
				"title": "Federation Error",
			})
			return
		}

		authEndpoint, ok := opMetadata["authorization_endpoint"].(string)
		if !ok || authEndpoint == "" {
			c.HTML(http.StatusInternalServerError, "error.html", gin.H{
				"error": "Authorization endpoint not found",
				"title": "Federation Error",
			})
			return
		}

		// Extract scopes_supported from OP metadata
		var scopes []string
		if scopesSupported, ok := opMetadata["scopes_supported"]; ok {
			if scopesArray, ok := scopesSupported.([]interface{}); ok {
				for _, s := range scopesArray {
					if scopeStr, ok := s.(string); ok {
						scopes = append(scopes, scopeStr)
					}
				}
			}
		}

		// If no scopes found in metadata, use defaults
		if len(scopes) == 0 {
			log.Printf("[WARN] No scopes_supported found in OP metadata, using defaults")
			scopes = []string{"openid", "profile", "email"}
		}

		scopesStr := strings.Join(scopes, " ")

		// Generate state and nonce for OIDC flow
		state := uuid.New().String()
		nonce := uuid.New().String()

		// Store in session (including client_id)
		session := sessions.Default(c)
		session.Set("state", state)
		session.Set("nonce", nonce)
		session.Set("provider", providerURL)
		session.Set("client_id", clientID)
		session.Set("scopes", scopesStr) // Store the scopes used
		if err := session.Save(); err != nil {
			log.Printf("[ERROR] Failed to save session: %v", err)
			c.HTML(http.StatusInternalServerError, "error.html", gin.H{
				"error": "Failed to save session",
				"title": "Session Error",
			})
			return
		}

		// Generate authorization URL
		authURL, err := url.Parse(authEndpoint)
		if err != nil {
			c.HTML(http.StatusInternalServerError, "error.html", gin.H{
				"error": "Invalid authorization endpoint",
				"title": "Configuration Error",
			})
			return
		}

		q := authURL.Query()
		q.Set("client_id", clientID)
		q.Set("redirect_uri", config.RedirectURI)
		q.Set("response_type", "code")
		q.Set("scope", scopesStr)
		q.Set("state", state)
		q.Set("nonce", nonce)
		authURL.RawQuery = q.Encode()

		log.Printf("[DEBUG] Redirecting user to: %s", authURL.String())

		// Redirect to the authorization URL
		c.Redirect(http.StatusFound, authURL.String())
	})

	// OIDC callback
	router.GET("/callback", func(c *gin.Context) {
		log.Printf("[DEBUG] /callback endpoint called")
		code := c.Query("code")
		state := c.Query("state")

		if code == "" || state == "" {
			log.Printf("[ERROR] Missing code or state in callback")
			c.String(http.StatusBadRequest, "Missing code or state parameter")
			return
		}

		// Verify state from session
		session := sessions.Default(c)
		sessionState := session.Get("state")
		providerURL := session.Get("provider")
		clientID := session.Get("client_id") // Get client_id from session instead

		if sessionState == nil || state != sessionState.(string) {
			log.Printf("[ERROR] Invalid state parameter: expected %v, got %s", sessionState, state)
			c.String(http.StatusBadRequest, "Invalid state parameter")
			return
		}

		if providerURL == nil {
			log.Printf("[ERROR] No provider URL in session")
			c.String(http.StatusBadRequest, "No provider found in session")
			return
		}

		if clientID == nil {
			log.Printf("[ERROR] No client_id in session")
			c.String(http.StatusBadRequest, "No client_id found in session")
			return
		}

		// Resolve provider statement to get token_endpoint
		statement, err := fedClient.ResolveEntityStatement(providerURL.(string), config.TrustAnchors[0])
		if err != nil {
			log.Printf("[ERROR] Failed to resolve entity statement: %v", err)
			c.String(http.StatusInternalServerError, "Failed to resolve entity statement")
			return
		}

		// Extract token_endpoint
		metadata, ok := statement["metadata"].(map[string]interface{})
		if !ok {
			log.Printf("[ERROR] Metadata not found in entity statement")
			c.String(http.StatusInternalServerError, "Metadata not found")
			return
		}

		opMetadata, ok := metadata["openid_provider"].(map[string]interface{})
		if !ok {
			log.Printf("[ERROR] OpenID Provider metadata not found")
			c.String(http.StatusInternalServerError, "OpenID Provider metadata not found")
			return
		}

		tokenEndpoint, ok := opMetadata["token_endpoint"].(string)
		if !ok || tokenEndpoint == "" {
			log.Printf("[ERROR] Token endpoint not found")
			c.String(http.StatusInternalServerError, "Token endpoint not found")
			return
		}

		// Exchange code for tokens using the OIDC client
		tokenParams := map[string]string{
			"grant_type":   "authorization_code",
			"code":         code,
			"redirect_uri": config.RedirectURI,
			"client_id":    clientID.(string),
		}

		// Exchange authorization code for tokens
		tokenResponse, err := exchangeCodeForToken(tokenEndpoint, tokenParams)
		if err != nil {
			log.Printf("[ERROR] Failed to exchange code for token: %v", err)
			c.String(http.StatusInternalServerError, "Failed to exchange code for token")
			return
		}

		// Replace ID token validation
		idToken, ok := tokenResponse["id_token"].(string)
		if !ok || idToken == "" {
			log.Printf("[ERROR] No id_token in response")
			c.String(http.StatusInternalServerError, "No id_token in response")
			return
		}

		claims, err := parseIDToken(idToken, clientID.(string))
		if err != nil {
			log.Printf("[ERROR] Invalid id_token: %v", err)
			c.String(http.StatusInternalServerError, "Invalid id_token")
			return
		}

		// Store user data in session
		for k, v := range claims {
			session.Set("user_"+k, v)
		}
		session.Set("authenticated", true)
		if accessToken, ok := tokenResponse["access_token"].(string); ok {
			session.Set("access_token", accessToken)
		}
		session.Save()

		// Render profile page
		c.HTML(http.StatusOK, "profile.html", gin.H{
			"title":    "User Profile",
			"id_token": claims,
			"provider": providerURL,
		})
	})

	// Federation endpoints
	router.GET("/fetch", func(c *gin.Context) {
		entityStatement, err := buildEntityStatement()
		if err != nil {
			c.String(http.StatusInternalServerError, "Failed to build entity statement")
			return
		}
		c.Header("Content-Type", "application/entity-statement+jwt")
		c.String(http.StatusOK, entityStatement)
	})

	// Serve JWKS
	router.GET("/jwks", func(c *gin.Context) {
		// Ensure we use exactly the same key and kid as when signing
		log.Printf("[DEBUG-SIGNATURE] JWKS request received. Current kid: %s", kid)
		log.Printf("[DEBUG-SIGNATURE] Public key X: %x", publicKey.X.Bytes())
		log.Printf("[DEBUG-SIGNATURE] Public key Y: %x", publicKey.Y.Bytes())

		// Generate fresh JWKS directly from the current key
		currentJWKS := map[string]interface{}{
			"keys": []map[string]interface{}{
				{
					"kty": "EC",
					"crv": "P-256",
					"kid": kid,
					"x":   base64.RawURLEncoding.EncodeToString(publicKey.X.Bytes()),
					"y":   base64.RawURLEncoding.EncodeToString(publicKey.Y.Bytes()),
					"use": "sig",
					"alg": "ES256",
				},
			},
		}

		// Log the JWKS we're serving
		jwksJSON, _ := json.MarshalIndent(currentJWKS, "", "  ")
		log.Printf("[DEBUG-SIGNATURE] Serving JWKS:\n%s", string(jwksJSON))

		// Serve the JWKS
		c.JSON(http.StatusOK, currentJWKS)
	})

	// Proxy federation metadata requests to avoid CORS issues
	router.GET("/proxy/federation-metadata", func(c *gin.Context) {
		targetURL := c.Query("url")
		sub := c.Query("sub")
		if targetURL == "" {
			c.String(http.StatusBadRequest, "Missing url parameter")
			return
		}

		// If sub is provided, append as query param
		if sub != "" {
			if strings.Contains(targetURL, "?") {
				targetURL += "&sub=" + url.QueryEscape(sub)
			} else {
				targetURL += "?sub=" + url.QueryEscape(sub)
			}
		}

		// Use federation client to fetch metadata
		result, err := fedClient.FetchRawData(targetURL)
		if err != nil {
			c.String(http.StatusBadGateway, "Failed to fetch: %v", err)
			return
		}

		c.Header("Content-Type", "application/entity-statement+jwt")
		c.String(http.StatusOK, string(result)) // Convert []byte to string
	})

	// Well-known OpenID Federation endpoint
	router.GET("/.well-known/openid-federation", func(c *gin.Context) {
		entityStatement, err := buildEntityStatement()
		if err != nil {
			c.String(http.StatusInternalServerError, "Failed to build entity statement")
			return
		}
		c.Header("Content-Type", "application/entity-statement+jwt")
		c.String(http.StatusOK, entityStatement)
	})

	// Federation resolve endpoint
	router.GET("/resolve", func(c *gin.Context) {
		// Get the entity to resolve
		entityID := c.Query("sub")
		if entityID == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Missing sub parameter"})
			return
		}

		// Get trust anchor to use (optional)
		trustAnchor := c.Query("anchor")
		if trustAnchor == "" && len(config.TrustAnchors) > 0 {
			trustAnchor = config.TrustAnchors[0] // Use first trust anchor if not specified
		}

		// Resolve the entity
		statement, err := fedClient.ResolveEntity(entityID, trustAnchor)
		if err != nil {
			log.Printf("[ERROR] Failed to resolve entity %s: %v", entityID, err)
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Failed to resolve entity: %v", err)})
			return
		}

		// Return the resolved entity statement
		c.Header("Content-Type", "application/entity-statement+jwt")
		c.String(http.StatusOK, statement)
	})

	// Logout endpoint
	router.GET("/logout", func(c *gin.Context) {
		session := sessions.Default(c)

		// Get provider URL to potentially perform RP-initiated logout
		providerURL := session.Get("provider")

		// Clear all session data
		session.Clear()
		if err := session.Save(); err != nil {
			log.Printf("[ERROR] Failed to clear session: %v", err)
		}

		log.Printf("[DEBUG] User logged out")

		// Check if we should perform RP-initiated logout
		endSessionEndpoint := c.Query("end_session_endpoint")
		if endSessionEndpoint != "" && providerURL != nil {
			// Redirect to provider's end_session_endpoint for proper logout
			logoutURL, err := url.Parse(endSessionEndpoint)
			if err == nil {
				q := logoutURL.Query()
				q.Set("post_logout_redirect_uri", config.EntityID)
				q.Set("client_id", session.Get("client_id").(string))
				logoutURL.RawQuery = q.Encode()

				log.Printf("[DEBUG] Redirecting to provider logout: %s", logoutURL.String())
				c.Redirect(http.StatusFound, logoutURL.String())
				return
			}
		}

		// Default logout - redirect to home page
		c.HTML(http.StatusOK, "logout.html", gin.H{
			"title":        "Logged Out",
			"entity_name":  config.EntityName,
			"organization": config.OrganizationName,
			"message":      "You have been successfully logged out",
			"home_url":     config.EntityID,
		})
	})

	// Post-logout callback (for when provider redirects back after logout)
	router.GET("/post-logout", func(c *gin.Context) {
		log.Printf("[DEBUG] Post-logout callback received")

		c.HTML(http.StatusOK, "logout.html", gin.H{
			"title":        "Logged Out",
			"entity_name":  config.EntityName,
			"organization": config.OrganizationName,
			"message":      "You have been successfully logged out from all services",
			"home_url":     config.EntityID,
		})
	})

	// Trust chains endpoint
	router.GET("/api/trust-chains", func(c *gin.Context) {
		log.Printf("[DEBUG] /api/trust-chains endpoint called")

		if fedClient == nil {
			log.Printf("[ERROR] Federation client is nil")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Federation client not initialized"})
			return
		}

		chains, err := fedClient.DiscoverTrustChains()
		if err != nil {
			log.Printf("[ERROR] Failed to discover trust chains: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}

		log.Printf("[DEBUG] Successfully discovered %d trust chains", len(chains))

		c.JSON(http.StatusOK, gin.H{
			"entity_id": config.EntityID,
			"chains":    chains,
			"timestamp": time.Now().Unix(),
		})
	})

	// Entity metadata endpoint
	router.GET("/api/entity/*entityId", func(c *gin.Context) {
		entityID := c.Param("entityId")

		// Remove the leading slash from wildcard parameter
		entityID = strings.TrimPrefix(entityID, "/")

		log.Printf("[DEBUG] Entity metadata requested for: %s", entityID)

		if fedClient == nil {
			log.Printf("[ERROR] Federation client is nil")
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": "Federation client not initialized",
			})
			return
		}

		// URL decode the entity ID
		decodedEntityID, err := url.QueryUnescape(entityID)
		if err != nil {
			log.Printf("[ERROR] Failed to decode entity ID %s: %v", entityID, err)
			c.JSON(http.StatusBadRequest, gin.H{
				"error": "Invalid entity ID encoding",
			})
			return
		}

		log.Printf("[DEBUG] Decoded entity ID: %s", decodedEntityID)
		log.Printf("[DEBUG] Available trust anchors: %v", fedClient.TrustAnchors)

		// Try to resolve entity metadata from any trust anchor
		var entityData map[string]interface{}
		var resolveError error
		var successfulTrustAnchor string

		for _, trustAnchor := range fedClient.TrustAnchors {
			log.Printf("[DEBUG] Trying to resolve %s via trust anchor %s", decodedEntityID, trustAnchor)

			// Special handling for self-resolution (when entity is resolving itself)
			if decodedEntityID == config.EntityID {
				log.Printf("[DEBUG] Self-resolution detected for %s", decodedEntityID)

				// For self-resolution, we can build our own entity statement
				entityStatement, err := buildEntityStatement()
				if err != nil {
					log.Printf("[ERROR] Failed to build self entity statement: %v", err)
					resolveError = err
					continue
				}

				// Parse our own entity statement
				parts := strings.Split(entityStatement, ".")
				if len(parts) != 3 {
					log.Printf("[ERROR] Invalid entity statement format")
					resolveError = fmt.Errorf("invalid entity statement format")
					continue
				}

				payload, err := base64.RawURLEncoding.DecodeString(parts[1])
				if err != nil {
					log.Printf("[ERROR] Failed to decode entity statement payload: %v", err)
					resolveError = err
					continue
				}

				var claims map[string]interface{}
				if err := json.Unmarshal(payload, &claims); err != nil {
					log.Printf("[ERROR] Failed to parse entity statement claims: %v", err)
					resolveError = err
					continue
				}

				entityData = claims
				successfulTrustAnchor = trustAnchor
				resolveError = nil
				log.Printf("[DEBUG] Successfully self-resolved via %s", trustAnchor)
				break
			} else {
				// Use federation client for other entities
				claims, err := fedClient.ResolveEntityClaims(decodedEntityID, trustAnchor)
				if err != nil {
					log.Printf("[DEBUG] Failed to resolve via %s: %v", trustAnchor, err)
					resolveError = err
					continue
				}

				entityData = claims
				successfulTrustAnchor = trustAnchor
				resolveError = nil
				log.Printf("[DEBUG] Successfully resolved via %s", trustAnchor)
				break
			}
		}

		if resolveError != nil {
			log.Printf("[ERROR] Failed to resolve entity %s from all trust anchors: %v", decodedEntityID, resolveError)
			c.JSON(http.StatusNotFound, gin.H{
				"error": fmt.Sprintf("Failed to resolve entity: %v", resolveError),
				"debug_info": gin.H{
					"entity_id":     decodedEntityID,
					"trust_anchors": fedClient.TrustAnchors,
					"last_error":    resolveError.Error(),
				},
			})
			return
		}

		log.Printf("[DEBUG] Entity resolved successfully via trust anchor: %s", successfulTrustAnchor)

		// Extract key information from the entity data
		response := gin.H{
			"entity_id":    decodedEntityID,
			"resolved_via": successfulTrustAnchor,
		}

		// Extract issuer and subject
		if iss, ok := entityData["iss"].(string); ok {
			response["issuer"] = iss
		}
		if sub, ok := entityData["sub"].(string); ok {
			response["subject"] = sub
		}

		// Extract timestamps
		if iat, ok := entityData["iat"].(float64); ok {
			response["issued_at"] = int64(iat)
		}
		if exp, ok := entityData["exp"].(float64); ok {
			response["expires_at"] = int64(exp)
		}

		// Extract metadata
		if metadata, ok := entityData["metadata"]; ok {
			response["metadata"] = metadata
		}

		// Extract JWKS
		if jwks, ok := entityData["jwks"]; ok {
			response["jwks"] = jwks
		}

		// Extract authority hints
		if hints, ok := entityData["authority_hints"]; ok {
			response["authority_hints"] = hints
		}

		// Add raw claims for debugging
		response["raw_claims"] = entityData

		log.Printf("[DEBUG] Returning entity metadata for %s (resolved via %s)", decodedEntityID, successfulTrustAnchor)
		c.JSON(http.StatusOK, response)
	})

	// Debug endpoint for testing trust anchor connectivity
	router.GET("/debug/trust-anchor/*anchor", func(c *gin.Context) {
		anchor := c.Param("anchor")
		if anchor == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "anchor parameter required"})
			return
		}

		// Remove leading slash from wildcard parameter
		anchor = strings.TrimPrefix(anchor, "/")

		// URL decode
		decodedAnchor, err := url.QueryUnescape(anchor)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid anchor URL"})
			return
		}

		// Add https:// if not present
		if !strings.HasPrefix(decodedAnchor, "http://") && !strings.HasPrefix(decodedAnchor, "https://") {
			decodedAnchor = "https://" + decodedAnchor
		}

		log.Printf("[DEBUG] Testing trust anchor: %s", decodedAnchor)

		results := make(map[string]interface{})

		// Test 1: Well-known endpoint
		wellKnownURL := fmt.Sprintf("%s/.well-known/openid-federation", decodedAnchor)
		log.Printf("[DEBUG] Testing well-known: %s", wellKnownURL)

		resp, err := http.Get(wellKnownURL)
		if err != nil {
			results["well_known_error"] = err.Error()
		} else {
			results["well_known_status"] = resp.StatusCode
			if resp.StatusCode == 200 {
				body, _ := io.ReadAll(resp.Body)
				results["well_known_length"] = len(body)

				// Try to parse JWT
				parts := strings.Split(string(body), ".")
				if len(parts) == 3 {
					payload, err := base64.RawURLEncoding.DecodeString(parts[1])
					if err == nil {
						var claims map[string]interface{}
						if json.Unmarshal(payload, &claims) == nil {
							results["well_known_iss"] = claims["iss"]
							results["well_known_sub"] = claims["sub"]
							if metadata, ok := claims["metadata"].(map[string]interface{}); ok {
								if fe, ok := metadata["federation_entity"].(map[string]interface{}); ok {
									results["list_endpoint"] = fe["federation_list_endpoint"]
									results["resolve_endpoint"] = fe["federation_resolve_endpoint"]
								}
							}
						}
					}
				}
			}
			resp.Body.Close()
		}

		// Test 2: List endpoint
		if listEndpoint, ok := results["list_endpoint"].(string); ok {
			log.Printf("[DEBUG] Testing list endpoint: %s", listEndpoint)
			resp, err := http.Get(listEndpoint)
			if err != nil {
				results["list_error"] = err.Error()
			} else {
				results["list_status"] = resp.StatusCode
				if resp.StatusCode == 200 {
					body, _ := io.ReadAll(resp.Body)
					results["list_length"] = len(body)

					// Parse list response
					parts := strings.Split(string(body), ".")
					if len(parts) == 3 {
						payload, err := base64.RawURLEncoding.DecodeString(parts[1])
						if err == nil {
							var listClaims map[string]interface{}
							if json.Unmarshal(payload, &listClaims) == nil {
								if entities, ok := listClaims["entities"].(map[string]interface{}); ok {
									results["entity_count"] = len(entities)
									entityList := make([]string, 0, len(entities))
									for entityID := range entities {
										entityList = append(entityList, entityID)
									}
									results["entities"] = entityList
								}
							}
						}
					}
				}
				resp.Body.Close()
			}
		}

		// Test 3: Resolve our RP (update this section)
		if resolveEndpoint, ok := results["resolve_endpoint"].(string); ok {
			resolveURL := fmt.Sprintf("%s?sub=%s&trust_anchor=%s",
				resolveEndpoint,
				url.QueryEscape(config.EntityID),
				url.QueryEscape(decodedAnchor))
			log.Printf("[DEBUG] Testing resolve for our RP: %s", resolveURL)

			resp, err := http.Get(resolveURL)
			if err != nil {
				results["resolve_error"] = err.Error()
			} else {
				results["resolve_status"] = resp.StatusCode
				if resp.StatusCode == 200 {
					body, _ := io.ReadAll(resp.Body)
					results["resolve_length"] = len(body)
				} else {
					body, _ := io.ReadAll(resp.Body)
					results["resolve_response"] = string(body)
				}
				resp.Body.Close()
			}
		}

		c.JSON(http.StatusOK, results)
	})

	// Debug federation client status
	router.GET("/debug/fed-client", func(c *gin.Context) {
		if fedClient == nil {
			c.JSON(http.StatusOK, gin.H{
				"status": "federation_client_nil",
				"error":  "Federation client is not initialized",
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"status":             "federation_client_ok",
			"entity_id":          fedClient.EntityID,
			"trust_anchors":      fedClient.TrustAnchors,
			"trust_anchor_count": len(fedClient.TrustAnchors),
			"using_resolver":     fedClient.IsUsingResolver(),
			"resolver_url":       fedClient.GetResolverURL(),
		})
	})

	// Add endpoint to toggle resolver usage
	router.POST("/debug/federation-client/resolver", func(c *gin.Context) {
		var req struct {
			UseResolver bool `json:"use_resolver"`
		}

		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		fedClient.SetUseResolver(req.UseResolver)

		c.JSON(http.StatusOK, gin.H{
			"message":        "Resolver usage updated",
			"using_resolver": fedClient.IsUsingResolver(),
		})
	})

	// Debug trust chains endpoint
	router.GET("/debug/trust-chains", func(c *gin.Context) {
		log.Printf("[DEBUG] Debug trust chains endpoint called")

		if fedClient == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"error": "Federation client not initialized",
			})
			return
		}

		// Discover trust chains using federation client
		trustChains, err := fedClient.DiscoverTrustChains()
		if err != nil {
			log.Printf("[ERROR] Failed to discover trust chains: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": err.Error(),
			})
			return
		}

		log.Printf("[DEBUG] Discovered %d trust chains", len(trustChains))

		// Add detailed information for debugging
		response := gin.H{
			"count":        len(trustChains),
			"trust_chains": trustChains,
			"debug_info": gin.H{
				"entity_id":      fedClient.EntityID,
				"trust_anchors":  fedClient.TrustAnchors,
				"using_resolver": fedClient.IsUsingResolver(),
				"resolver_url":   fedClient.GetResolverURL(),
			},
		}

		// Log each chain for debugging
		for i, chain := range trustChains {
			log.Printf("[DEBUG] Chain %d: EntityID=%s, TrustAnchor=%s, Status=%s, ChainLength=%d, Error=%s",
				i, chain.EntityID, chain.TrustAnchor, chain.Status, len(chain.Chain), chain.Error)

			for j, entity := range chain.Chain {
				log.Printf("[DEBUG] Chain %d, Entity %d: ID=%s, Issuer=%s, Subject=%s, Validated=%t",
					i, j, entity.EntityID, entity.Issuer, entity.Subject, entity.Validated)
			}
		}

		c.JSON(http.StatusOK, response)
	})

	// Debug resolver connectivity
	router.GET("/debug/resolver", func(c *gin.Context) {
		if fedClient == nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": "Federation client not initialized",
			})
			return
		}

		status := gin.H{
			"using_resolver": fedClient.IsUsingResolver(),
			"resolver_url":   fedClient.GetResolverURL(),
		}

		if fedClient.IsUsingResolver() {
			// Test resolver connectivity
			resolverURL := fedClient.GetResolverURL()
			healthURL := fmt.Sprintf("%s/health", resolverURL)

			resp, err := http.Get(healthURL)
			if err != nil {
				status["resolver_health"] = "unreachable"
				status["resolver_error"] = err.Error()
			} else {
				defer resp.Body.Close()
				status["resolver_health"] = "reachable"
				status["resolver_status_code"] = resp.StatusCode

				if resp.StatusCode == 200 {
					body, _ := io.ReadAll(resp.Body)
					var healthResp map[string]interface{}
					json.Unmarshal(body, &healthResp)
					status["resolver_health_data"] = healthResp
				}
			}
		}

		c.JSON(http.StatusOK, status)
	})

	// Add this debug endpoint to test entity resolution
	router.GET("/debug/resolve/*entityId", func(c *gin.Context) {
		entityID := c.Param("entityId")

		// Remove the leading slash from wildcard parameter
		entityID = strings.TrimPrefix(entityID, "/")

		decodedEntityID, err := url.QueryUnescape(entityID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid entity ID"})
			return
		}

		log.Printf("[DEBUG] Testing resolution for: %s", decodedEntityID)

		results := gin.H{
			"entity_id": decodedEntityID,
			"tests":     make(map[string]interface{}),
		}

		// Test 1: Self resolution check
		if decodedEntityID == config.EntityID {
			entityStatement, err := buildEntityStatement()
			if err != nil {
				results["tests"].(map[string]interface{})["self_build"] = gin.H{
					"success": false,
					"error":   err.Error(),
				}
			} else {
				results["tests"].(map[string]interface{})["self_build"] = gin.H{
					"success":          true,
					"statement_length": len(entityStatement),
				}
			}
		}

		// Test 2: Federation client resolution
		if fedClient != nil {
			for _, trustAnchor := range fedClient.TrustAnchors {
				testKey := fmt.Sprintf("resolve_via_%s", strings.Replace(trustAnchor, "https://", "", 1))

				jwtStatement, err := fedClient.ResolveEntity(decodedEntityID, trustAnchor)
				if err != nil {
					results["tests"].(map[string]interface{})[testKey] = gin.H{
						"success": false,
						"error":   err.Error(),
					}
				} else {
					results["tests"].(map[string]interface{})[testKey] = gin.H{
						"success":          true,
						"statement_length": len(jwtStatement),
					}
				}
			}
		}

		c.JSON(http.StatusOK, results)
	})
}

// Health check handler
func healthHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":        "healthy",
		"entity_id":     config.EntityID,
		"service":       "Federation RP",
		"timestamp":     time.Now().Unix(),
		"trust_anchors": config.TrustAnchors,
	})
}

// Metrics handler
func metricsHandler(c *gin.Context) {
	metrics.UpdateUptime()
	promhttp.Handler().ServeHTTP(c.Writer, c.Request)
}

// Exchange authorization code for tokens
func exchangeCodeForToken(tokenEndpoint string, params map[string]string) (map[string]interface{}, error) {
	// Create form data
	form := url.Values{}
	for k, v := range params {
		form.Add(k, v)
	}

	// Make token request
	resp, err := http.PostForm(tokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Read response
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token request failed: %s", body)
	}

	// Parse response
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	return result, nil
}

func parseIDToken(idToken string, clientID string) (map[string]interface{}, error) {
	// Parse the JWT without validation for now
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid id_token format")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode id_token payload: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("failed to parse id_token claims: %w", err)
	}

	// Perform minimal validation
	if iss, ok := claims["iss"].(string); !ok || iss == "" {
		return nil, fmt.Errorf("missing issuer in id_token")
	}

	if aud, ok := claims["aud"].(string); !ok || aud != clientID {
		// Some providers use an array for aud
		if audArr, ok := claims["aud"].([]interface{}); ok {
			found := false
			for _, a := range audArr {
				if a.(string) == clientID {
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("client_id not found in audience")
			}
		} else {
			return nil, fmt.Errorf("invalid audience in id_token")
		}
	}

	return claims, nil
}

func main() {
	// Initialize
	if err := initConfig(); err != nil {
		log.Fatalf("Failed to initialize config: %v", err)
	}

	if err := initKeys(); err != nil {
		log.Fatalf("Failed to initialize keys: %v", err)
	}

	// Initialize clients (including federation client with resolver support)
	if err := initClients(); err != nil {
		log.Fatalf("Failed to initialize clients: %v", err)
	}

	log.Printf("[DEBUG] Federation client initialized with entity_id: %s, trust_anchors: %v",
		config.EntityID, config.TrustAnchors)

	// Set up Gin
	if !config.Debug {
		gin.SetMode(gin.ReleaseMode)
	}

	router := gin.Default()

	// Define custom template functions
	router.SetFuncMap(template.FuncMap{
		"default": func(defaultValue interface{}, value interface{}) interface{} {
			if value == nil {
				return defaultValue
			}
			if s, ok := value.(string); ok && s == "" {
				return defaultValue
			}
			return value
		},
		"sub": func(a, b int) int {
			return a - b
		},
		"add": func(a, b int) int {
			return a + b
		},
		"upper": strings.ToUpper,
		"getEntityName": func(entityID string) string {
			if u, err := url.Parse(entityID); err == nil {
				return u.Hostname()
			}
			return entityID
		},
		"json": func(v interface{}) string {
			b, err := json.MarshalIndent(v, "", "  ")
			if err != nil {
				return fmt.Sprintf("Error marshaling to JSON: %v", err)
			}
			return string(b)
		},
	})

	// Set up sessions
	router.Use(sessions.Sessions("oidc-session", cookie.NewStore([]byte(sessionSecret))))

	// Load templates
	router.LoadHTMLGlob("templates/*")

	// Static files
	router.Static("/static", "./static")

	// Set up routes
	setupRoutes(router)

	// Start server
	log.Printf("Federation-compliant RP running on :%s", port)
	if err := router.Run(":" + port); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
