package oidc

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sync"

	"github.com/golang-jwt/jwt/v5"
)

// HandleCallbackWithMetadata uses the resolved provider metadata JWT for authentication callback
func (c *Client) HandleCallbackWithMetadata(code, state, providerMetadataJWT string, clientID string) (*UserInfo, error) {
	// Retrieve session
	c.mutex.RLock()
	_, exists := c.sessions[state]
	c.mutex.RUnlock()
	if !exists {
		return nil, fmt.Errorf("invalid state parameter")
	}
	// Clean up session
	c.mutex.Lock()
	delete(c.sessions, state)
	c.mutex.Unlock()

	// Use provider metadata from JWT
	providerMetadata, err := c.extractProviderMetadata(providerMetadataJWT)
	if err != nil {
		return nil, fmt.Errorf("failed to extract provider metadata: %w", err)
	}
	tokenEndpoint := providerMetadata.TokenEndpoint
	if tokenEndpoint == "" {
		return nil, fmt.Errorf("provider metadata missing token endpoint")
	}

	// Prepare token request
	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("code", code)
	data.Set("redirect_uri", c.RedirectURI)
	data.Set("client_id", clientID)

	fmt.Printf("[DEBUG] Token request to: %s\n", tokenEndpoint)
	fmt.Printf("[DEBUG] Token request params: grant_type=%s, code=%s, redirect_uri=%s, client_id=%s\n",
		data.Get("grant_type"), data.Get("code"), data.Get("redirect_uri"), data.Get("client_id"))

	resp, err := http.PostForm(tokenEndpoint, data)
	if err != nil {
		return nil, fmt.Errorf("token endpoint request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("token endpoint returned status %d", resp.StatusCode)
	}
	var tokenResp struct {
		AccessToken string `json:"access_token"`
		IdToken     string `json:"id_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to decode token response: %w", err)
	}

	// Parse ID token (without verification for demo)
	var idClaims jwt.MapClaims
	_, _, err = new(jwt.Parser).ParseUnverified(tokenResp.IdToken, &idClaims)
	if err != nil {
		return nil, fmt.Errorf("failed to parse id_token: %w", err)
	}

	userInfo := &UserInfo{
		Subject: fmt.Sprintf("%v", idClaims["sub"]),
		Name:    fmt.Sprintf("%v", idClaims["name"]),
		Email:   fmt.Sprintf("%v", idClaims["email"]),
		Claims:  idClaims,
	}

	return userInfo, nil
}

type Client struct {
	RedirectURI      string
	SessionSecret    string
	UpstreamClientID string
	sessions         map[string]*Session
	mutex            sync.RWMutex
}

// InitiateLoginWithClientID builds the authorization URL using a provided client_id
func (c *Client) InitiateLoginWithClientID(resolvedMetadataJWT, providerURL, clientID string) (string, string, error) {
	log.Println("[DEBUG] Initiating login with provider metadata JWT and client_id:", resolvedMetadataJWT, clientID)

	providerMetadata, err := c.extractProviderMetadata(resolvedMetadataJWT)
	if err != nil {
		return "", "", fmt.Errorf("failed to extract provider metadata: %w", err)
	}

	// Generate state and nonce
	state, err := generateRandomString(32)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate state: %w", err)
	}

	nonce, err := generateRandomString(32)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Store session
	c.mutex.Lock()
	c.sessions[state] = &Session{
		State:    state,
		ClientID: clientID,
		Provider: providerURL,
		Nonce:    nonce,
	}
	c.mutex.Unlock()

	// Build authorization URL
	authURL, err := url.Parse(providerMetadata.AuthorizationEndpoint)
	if err != nil {
		return "", "", fmt.Errorf("invalid authorization endpoint: %w", err)
	}

	params := url.Values{}
	params.Add("response_type", "code")
	params.Add("client_id", clientID)
	params.Add("redirect_uri", c.RedirectURI)
	params.Add("scope", "openid profile email")
	params.Add("state", state)
	params.Add("nonce", nonce)

	authURL.RawQuery = params.Encode()

	return authURL.String(), state, nil
}

type Session struct {
	State        string
	ClientID     string
	Provider     string
	CodeVerifier string
	Nonce        string
}

type ProviderMetadata struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSUri               string `json:"jwks_uri"`
	Issuer                string `json:"issuer"`
}

type UserInfo struct {
	Subject string                 `json:"sub"`
	Name    string                 `json:"name,omitempty"`
	Email   string                 `json:"email,omitempty"`
	Picture string                 `json:"picture,omitempty"`
	Claims  map[string]interface{} `json:"claims,omitempty"`
}

func NewClient(redirectURI, sessionSecret string) (*Client, error) {
	// TODO: Pass UpstreamClientID from config or env
	return &Client{
		RedirectURI:   redirectURI,
		SessionSecret: sessionSecret,
		sessions:      make(map[string]*Session),
	}, nil
}

func (c *Client) InitiateLogin(resolvedMetadataJWT, providerURL string) (string, string, error) {
	// Parse the resolved metadata JWT
	log.Println("[DEBUG] Initiating login with provider metadata JWT:", resolvedMetadataJWT)

	providerMetadata, err := c.extractProviderMetadata(resolvedMetadataJWT)
	if err != nil {
		return "", "", fmt.Errorf("failed to extract provider metadata: %w", err)
	}

	log.Println("[DEBUG] Extracted provider metadata:", providerMetadata)

	// Generate state and nonce
	state, err := generateRandomString(32)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate state: %w", err)
	}

	nonce, err := generateRandomString(32)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Store session
	c.mutex.Lock()
	c.sessions[state] = &Session{
		State:    state,
		Provider: providerURL,
		Nonce:    nonce,
	}
	c.mutex.Unlock()

	// Build authorization URL
	authURL, err := url.Parse(providerMetadata.AuthorizationEndpoint)

	if err != nil {
		return "", "", fmt.Errorf("invalid authorization endpoint: %w", err)
	}

	log.Println("[DEBUG] Authorization endpoint URL:", authURL)

	params := url.Values{}
	params.Add("response_type", "code")
	params.Add("client_id", "dynamic") // Will be registered dynamically
	params.Add("redirect_uri", c.RedirectURI)
	params.Add("scope", "openid profile email")
	params.Add("state", state)
	params.Add("nonce", nonce)

	authURL.RawQuery = params.Encode()

	return authURL.String(), state, nil
}

func (c *Client) HandleCallback(code, state string) (*UserInfo, error) {
	// Retrieve session
	c.mutex.RLock()
	session, exists := c.sessions[state]
	c.mutex.RUnlock()

	if !exists {
		return nil, fmt.Errorf("invalid state parameter")
	}

	// Clean up session
	c.mutex.Lock()
	delete(c.sessions, state)
	c.mutex.Unlock()

	// Exchange code for tokens
	providerMetadata, err := c.extractProviderMetadata(session.Provider)
	if err != nil {
		return nil, fmt.Errorf("failed to extract provider metadata: %w", err)
	}

	tokenEndpoint := providerMetadata.TokenEndpoint
	if tokenEndpoint == "" {
		return nil, fmt.Errorf("provider metadata missing token endpoint")
	}

	// Prepare token request
	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("code", code)
	data.Set("redirect_uri", c.RedirectURI)
	data.Set("client_id", c.RedirectURI) // Use entity ID for automatic registration

	resp, err := http.PostForm(tokenEndpoint, data)
	if err != nil {
		return nil, fmt.Errorf("token endpoint request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("token endpoint returned status %d", resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		IdToken     string `json:"id_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to decode token response: %w", err)
	}

	// Parse ID token (without verification for demo)
	var idClaims jwt.MapClaims
	_, _, err = new(jwt.Parser).ParseUnverified(tokenResp.IdToken, &idClaims)
	if err != nil {
		return nil, fmt.Errorf("failed to parse id_token: %w", err)
	}

	userInfo := &UserInfo{
		Subject: fmt.Sprintf("%v", idClaims["sub"]),
		Name:    fmt.Sprintf("%v", idClaims["name"]),
		Email:   fmt.Sprintf("%v", idClaims["email"]),
		Claims:  idClaims,
	}

	return userInfo, nil
}

func (c *Client) extractProviderMetadata(jwtString string) (*ProviderMetadata, error) {
	// Parse JWT without verification for now
	token, _, err := new(jwt.Parser).ParseUnverified(jwtString, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("failed to parse JWT: %w", err)
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("invalid JWT claims")
	}

	// Extract metadata
	metadata, ok := claims["metadata"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("no metadata found in JWT")
	}

	// Look for openid_provider metadata
	opMetadata, ok := metadata["openid_provider"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("no openid_provider metadata found")
	}

	providerMetadata := &ProviderMetadata{}

	if authEndpoint, ok := opMetadata["authorization_endpoint"].(string); ok {
		providerMetadata.AuthorizationEndpoint = authEndpoint
	}
	if tokenEndpoint, ok := opMetadata["token_endpoint"].(string); ok {
		providerMetadata.TokenEndpoint = tokenEndpoint
	}
	if userInfoEndpoint, ok := opMetadata["userinfo_endpoint"].(string); ok {
		providerMetadata.UserInfoEndpoint = userInfoEndpoint
	}
	if jwksUri, ok := opMetadata["jwks_uri"].(string); ok {
		providerMetadata.JWKSUri = jwksUri
	}
	if issuer, ok := claims["iss"].(string); ok {
		providerMetadata.Issuer = issuer
	}

	if providerMetadata.AuthorizationEndpoint == "" {
		return nil, fmt.Errorf("no authorization_endpoint found in provider metadata")
	}

	return providerMetadata, nil
}

func generateRandomString(length int) (string, error) {
	bytes := make([]byte, length)
	_, err := rand.Read(bytes)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(bytes)[:length], nil
}
