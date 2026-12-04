package auth_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type storedRefreshToken struct {
	ID        int64
	UserID    string
	Family    string
	TokenHash string
	ExpiresAt time.Time
	RotatedAt *time.Time
	RevokedAt *time.Time
}

func tokenOptions() laravel.Options {
	app := options()
	app.Migrations = append(app.Migrations, db.Migration{
		Name: "0002_create_refresh_tokens_table",
		Run:  auth.CreateRefreshTokenTable,
	})
	app.Routes.API = tokenAPI

	return app
}

func newTokenClient(t *testing.T) *laraveltest.Client {
	t.Helper()

	return laraveltest.New(t, tokenOptions(), laraveltest.RefreshDatabase)
}

func tokenAPI(route *routing.Router, cfg *config.Config) {
	route.Post("/token", func(r *web.Request) *web.Response {
		var body struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := r.BindInto(&body); err != nil {
			return web.Fail(err)
		}
		user, err := auth.Validate[User](r, body.Email, body.Password)
		if err != nil {
			return web.Fail(err)
		}
		if user == nil {
			return web.Fail(auth.ErrUnauthenticated)
		}
		tokens, err := auth.IssueTokens(r, user)
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(tokens)
	})
	route.Post("/token/refresh", func(r *web.Request) *web.Response {
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := r.BindInto(&body); err != nil {
			return web.Fail(err)
		}
		tokens, err := auth.RefreshTokens[User](r, body.RefreshToken)
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(tokens)
	})
	route.Post("/token/revoke", func(r *web.Request) *web.Response {
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := r.BindInto(&body); err != nil {
			return web.Fail(err)
		}
		if err := auth.RevokeRefreshToken(r, body.RefreshToken); err != nil {
			return web.Fail(err)
		}

		return web.Text("revoked")
	})
	route.Middleware(auth.Via(auth.Bearer[User])).Get("/me", func(r *web.Request) *web.Response {
		return web.JSON(r.User[User]())
	})
}

func refreshRows(t *testing.T, client *laraveltest.Client) []storedRefreshToken {
	t.Helper()

	rows, err := db.Table("refresh_tokens").OrderBy("id").Get[storedRefreshToken](client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return rows
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))

	return hex.EncodeToString(sum[:])
}

// testJWT signs header and payload with key the way an access token is signed.
func testJWT(t *testing.T, key string, header, payload []byte) string {
	t.Helper()

	encoded := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(encoded))

	return encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func signedBy(token, key string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(parts[0] + "." + parts[1]))

	return hmac.Equal(signature, mac.Sum(nil))
}

func TestIssueAndBearerAuthenticateTheUser(t *testing.T) {
	client := newTokenClient(t)
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	other := createUser(t, client, "Abigail", "abigail@laravel.com", "secret")

	tokens, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}
	if tokens.TokenType != "Bearer" || tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatalf("issued %#v", tokens)
	}
	deadline := time.Unix(client.Now().Add(15*time.Minute).Unix(), 0)
	if !tokens.ExpiresAt.Equal(deadline) {
		t.Errorf("access token expires at %s, want %s", tokens.ExpiresAt, deadline)
	}

	parts := strings.Split(tokens.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("access token has %d parts", len(parts))
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatal(err)
	}
	if header.Alg != "HS256" || header.Typ != "JWT" {
		t.Errorf("header = %#v", header)
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Sub string `json:"sub"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Sub != itoa(user.ID) {
		t.Errorf("sub = %s, want %s", claims.Sub, itoa(user.ID))
	}
	if strings.Contains(string(payloadJSON), tokens.RefreshToken) || strings.Contains(string(headerJSON), tokens.RefreshToken) {
		t.Error("the access token contains the refresh token")
	}
	if claims.Sub == itoa(other.ID) {
		t.Error("the access token names the other user")
	}

	client.WithToken(tokens.AccessToken).GetJSON("/api/me").AssertOK().AssertJSONPath("name", "Taylor")
	client.GetJSON("/api/me").AssertUnauthorized()
	client.WithHeader("Authorization", "Token "+tokens.AccessToken).GetJSON("/api/me").AssertUnauthorized()
	client.PostJSON("/api/token", map[string]string{"email": "taylor@laravel.com", "password": "wrong"}).AssertUnauthorized()
	client.PostJSON("/api/token", map[string]string{"email": "taylor@laravel.com", "password": "secret"}).AssertOK().AssertJSONPath("token_type", "Bearer")
}

func TestAccessTokensExpire(t *testing.T) {
	client := newTokenClient(t).FreezeSecond()
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	tokens, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}

	client.Travel(15*time.Minute - time.Second)
	client.WithToken(tokens.AccessToken).GetJSON("/api/me").AssertOK().AssertJSONPath("name", "Taylor")

	client.Travel(time.Second)
	client.WithToken(tokens.AccessToken).GetJSON("/api/me").AssertUnauthorized()
}

func TestAccessTokensRejectNoneAndOtherAlgorithms(t *testing.T) {
	app := tokenOptions()
	key := app.Config.App.Key
	client := laraveltest.New(t, app, laraveltest.RefreshDatabase)
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	exp := client.Now().Add(time.Minute).Unix()
	payload, _ := json.Marshal(struct {
		Sub string `json:"sub"`
		Exp int64  `json:"exp"`
	}{Sub: itoa(user.ID), Exp: exp})

	for _, alg := range []string{"none", "None", "NONE", "HS384", "HS512", "RS256"} {
		header, _ := json.Marshal(struct {
			Alg string `json:"alg"`
			Typ string `json:"typ"`
		}{Alg: alg, Typ: "JWT"})
		token := testJWT(t, key, header, payload)
		client.WithToken(token).GetJSON("/api/me").AssertUnauthorized()
	}

	// A classic unsigned none token, including an empty signature segment.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	body := base64.RawURLEncoding.EncodeToString(payload)
	client.WithToken(noneHeader + "." + body + ".").GetJSON("/api/me").AssertUnauthorized()
	client.WithToken(noneHeader + "." + body + "." + base64.RawURLEncoding.EncodeToString([]byte("none"))).GetJSON("/api/me").AssertUnauthorized()
}

func TestAccessTokensRejectATamperedToken(t *testing.T) {
	app := tokenOptions()
	key := app.Config.App.Key
	client := laraveltest.New(t, app, laraveltest.RefreshDatabase)
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	tokens, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}
	if !signedBy(tokens.AccessToken, key) {
		t.Fatal("access token is not signed with the application key")
	}

	parts := strings.Split(tokens.AccessToken, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	payload = append(payload, ' ')
	parts[1] = base64.RawURLEncoding.EncodeToString(payload)
	client.WithToken(strings.Join(parts, ".")).GetJSON("/api/me").AssertUnauthorized()

	// A signature from another key is rejected, as is a token with no expiry.
	other := testJWT(t, "base64:bm90LXRoZS1rZXk=", mustJSON(t, map[string]string{"alg": "HS256", "typ": "JWT"}), mustJSON(t, map[string]any{"sub": itoa(user.ID), "exp": client.Now().Add(time.Minute).Unix()}))
	client.WithToken(other).GetJSON("/api/me").AssertUnauthorized()
	noExp := testJWT(t, key, mustJSON(t, map[string]string{"alg": "HS256", "typ": "JWT"}), []byte(`{"sub":"`+itoa(user.ID)+`"}`))
	client.WithToken(noExp).GetJSON("/api/me").AssertUnauthorized()

	expired := testJWT(t, key, mustJSON(t, map[string]string{"alg": "HS256", "typ": "JWT"}), mustJSON(t, map[string]any{"sub": itoa(user.ID), "exp": client.Now().Add(-time.Minute).Unix()}))
	client.WithToken(expired).GetJSON("/api/me").AssertUnauthorized()
}

func TestPreviousKeysVerifyAccessTokensButDoNotSignThem(t *testing.T) {
	app := tokenOptions()
	current := app.Config.App.Key
	previous := crypt.GenerateKey(crypt.AES256CBC)
	app.Config.App.PreviousKeys = []string{previous}
	client := laraveltest.New(t, app, laraveltest.RefreshDatabase)
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")

	header := mustJSON(t, map[string]string{"alg": "HS256", "typ": "JWT"})
	payload := mustJSON(t, map[string]any{"sub": itoa(user.ID), "exp": client.Now().Add(time.Minute).Unix()})
	client.WithToken(testJWT(t, previous, header, payload)).GetJSON("/api/me").AssertOK().AssertJSONPath("name", "Taylor")
	client.WithToken(testJWT(t, crypt.GenerateKey(crypt.AES256CBC), header, payload)).GetJSON("/api/me").AssertUnauthorized()

	tokens, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}
	if !signedBy(tokens.AccessToken, current) {
		t.Error("new access tokens are not signed with the current key")
	}
	if signedBy(tokens.AccessToken, previous) {
		t.Error("new access tokens are signed with a previous key")
	}
	client.WithToken(tokens.AccessToken).GetJSON("/api/me").AssertOK()
}

func TestRefreshTokensAreStoredAsHashes(t *testing.T) {
	client := newTokenClient(t)
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	tokens, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}

	rows := refreshRows(t, client)
	if len(rows) != 1 {
		t.Fatalf("stored %d refresh tokens, want 1", len(rows))
	}
	row := rows[0]
	if row.TokenHash != sha256Hex(tokens.RefreshToken) {
		t.Errorf("token_hash = %s, want sha256 of the refresh token", row.TokenHash)
	}
	if row.TokenHash == tokens.RefreshToken || strings.Contains(row.TokenHash, tokens.RefreshToken) {
		t.Error("the database holds the refresh token")
	}
	if row.UserID != itoa(user.ID) || row.Family == "" || row.RotatedAt != nil || row.RevokedAt != nil {
		t.Errorf("stored row = %#v", row)
	}
	if !row.ExpiresAt.After(client.Now().Add(29 * 24 * time.Hour)) {
		t.Errorf("refresh token expires at %s, want about 30 days from %s", row.ExpiresAt, client.Now())
	}
}

func TestRefreshRotatesTheRefreshToken(t *testing.T) {
	client := newTokenClient(t)
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	first, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}

	second, err := auth.RefreshTokens[User](client.Context(), first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if second.AccessToken == "" || second.AccessToken == first.AccessToken || second.RefreshToken == "" || second.RefreshToken == first.RefreshToken {
		t.Fatal("refresh returned the same tokens")
	}
	client.WithToken(second.AccessToken).GetJSON("/api/me").AssertOK().AssertJSONPath("name", "Taylor")
	client.WithToken(first.AccessToken).GetJSON("/api/me").AssertOK()

	rows := refreshRows(t, client)
	if len(rows) != 2 {
		t.Fatalf("stored %d refresh tokens, want 2", len(rows))
	}
	if rows[0].TokenHash != sha256Hex(first.RefreshToken) || rows[0].RotatedAt == nil || rows[0].RevokedAt != nil {
		t.Errorf("rotated row = %#v", rows[0])
	}
	if rows[1].TokenHash != sha256Hex(second.RefreshToken) || rows[1].RotatedAt != nil || rows[1].RevokedAt != nil {
		t.Errorf("replacement row = %#v", rows[1])
	}
	if rows[0].Family == "" || rows[0].Family != rows[1].Family {
		t.Errorf("families %q and %q", rows[0].Family, rows[1].Family)
	}

	third, err := auth.RefreshTokens[User](client.Context(), second.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	client.WithToken(third.AccessToken).GetJSON("/api/me").AssertOK().AssertJSONPath("name", "Taylor")
}

func TestRefreshTokensExpire(t *testing.T) {
	client := newTokenClient(t).FreezeSecond()
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	tokens, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}

	client.Travel(30*24*time.Hour - time.Second)
	refreshed, err := auth.RefreshTokens[User](client.Context(), tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	client.WithToken(refreshed.AccessToken).GetJSON("/api/me").AssertOK()

	client.Travel(30*24*time.Hour + time.Second)
	_, err = auth.RefreshTokens[User](client.Context(), refreshed.RefreshToken)
	if !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("expired refresh returned %v", err)
	}
	rows := refreshRows(t, client)
	if len(rows) != 2 || rows[1].RevokedAt != nil || rows[1].RotatedAt != nil {
		t.Errorf("an expired refresh token was revoked or rotated: %#v", rows)
	}
}

func TestReusingARotatedRefreshTokenRevokesTheFamily(t *testing.T) {
	client := newTokenClient(t)
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	first, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}
	second, err := auth.RefreshTokens[User](client.Context(), first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}

	// Another login is a different family and stays usable.
	other, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}

	_, err = auth.RefreshTokens[User](client.Context(), first.RefreshToken)
	if !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("reuse returned %v", err)
	}
	_, err = auth.RefreshTokens[User](client.Context(), second.RefreshToken)
	if !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("replacement after reuse returned %v", err)
	}
	kept, err := auth.RefreshTokens[User](client.Context(), other.RefreshToken)
	if err != nil {
		t.Fatalf("another family's refresh token was revoked: %v", err)
	}
	client.WithToken(kept.AccessToken).GetJSON("/api/me").AssertOK()

	rows := refreshRows(t, client)
	var reused int
	for _, row := range rows {
		if row.Family == refreshFamily(t, rows, first.RefreshToken) && row.RevokedAt == nil {
			t.Errorf("family token %s was not revoked", row.TokenHash)
		}
		if row.RevokedAt != nil {
			reused++
		}
	}
	if reused < 2 {
		t.Errorf("revoked %d tokens, want the rotated token and its replacement", reused)
	}

	res := client.PostJSON("/api/token/refresh", map[string]string{"refresh_token": first.RefreshToken})
	res.AssertUnauthorized()
}

func TestRevokeRefreshToken(t *testing.T) {
	client := newTokenClient(t)
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	tokens, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}

	if err := auth.RevokeRefreshToken(client.Context(), tokens.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if err := auth.RevokeRefreshToken(client.Context(), tokens.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if err := auth.RevokeRefreshToken(client.Context(), "missing-token"); err != nil {
		t.Fatal(err)
	}

	_, err = auth.RefreshTokens[User](client.Context(), tokens.RefreshToken)
	if !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("revoked refresh returned %v", err)
	}
	client.WithToken(tokens.AccessToken).GetJSON("/api/me").AssertOK().AssertJSONPath("name", "Taylor")

	rows := refreshRows(t, client)
	if len(rows) != 1 || rows[0].RevokedAt == nil || rows[0].RotatedAt != nil {
		t.Errorf("revoked row = %#v", rows)
	}

	client.PostJSON("/api/token/revoke", map[string]string{"refresh_token": "missing-token"}).AssertOK().AssertSee("revoked")
}

func TestBearerRejectsAUserTheProviderLeavesOut(t *testing.T) {
	app := tokenOptions()
	app.Users = []laravel.UserProvider{laravel.Users[User](activeUsers{})}
	client := laraveltest.New(t, app, laraveltest.RefreshDatabase)
	user := createUser(t, client, "Suspended", "suspended@laravel.com", "secret")
	tokens, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}

	client.WithToken(tokens.AccessToken).GetJSON("/api/me").AssertUnauthorized()
	_, err = auth.RefreshTokens[User](client.Context(), tokens.RefreshToken)
	if !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("refresh for a user the provider leaves out returned %v", err)
	}
	rows := refreshRows(t, client)
	if len(rows) != 1 || rows[0].RevokedAt == nil {
		t.Errorf("refresh token for a missing user = %#v", rows)
	}
}

func TestSessionLoginIsUnchangedByTokens(t *testing.T) {
	client := newTokenClient(t)
	createUser(t, client, "Taylor", "taylor@laravel.com", "secret")

	client.Post("/login", url.Values{"email": {"taylor@laravel.com"}, "password": {"secret"}}).AssertRedirect("/dashboard")
	client.Get("/dashboard").AssertOK().AssertSee("Hello, Taylor")
	client.GetJSON("/api/me").AssertUnauthorized()
}

func refreshFamily(t *testing.T, rows []storedRefreshToken, refreshToken string) string {
	t.Helper()

	hash := sha256Hex(refreshToken)
	for _, row := range rows {
		if row.TokenHash == hash {
			return row.Family
		}
	}
	t.Fatalf("no stored hash for the refresh token")

	return ""
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()

	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}

	return encoded
}
