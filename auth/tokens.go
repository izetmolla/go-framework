package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"
	"strings"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/internal/scope"
	"go.laravel.com/schema"
	"go.laravel.com/web"
)

const (
	// accessLifetime is how long a JWT access token authenticates requests.
	accessLifetime = 15 * time.Minute
	// refreshLifetime is how long a refresh token can be exchanged.
	refreshLifetime = 30 * 24 * time.Hour
	// refreshTokensTable stores hashes of refresh tokens, never the tokens.
	refreshTokensTable = "refresh_tokens"
	// accessAlgorithm is the only JWT alg this package accepts.
	accessAlgorithm = "HS256"
)

// Tokens is a short-lived access token and the refresh token that renews it.
// ExpiresAt is when the access token stops working. The refresh token lasts
// longer and is not itself a JWT.
type Tokens struct {
	// TokenType is the Authorization scheme for AccessToken, always "Bearer".
	TokenType string `json:"token_type"`
	// AccessToken is a JWT signed with the application key. It carries the
	// user's ID and an expiry, and it authenticates API requests for
	// [accessLifetime].
	AccessToken string `json:"access_token"`
	// RefreshToken replaces AccessToken. Store it on the client. Only its
	// SHA-256 hash is stored in the database.
	RefreshToken string `json:"refresh_token"`
	// ExpiresAt is when AccessToken expires.
	ExpiresAt time.Time `json:"expires_at"`
}

// ErrInvalidRefreshToken is returned when a refresh token is missing, unknown,
// expired, revoked, or already rotated. Presenting a rotated refresh token
// also revokes every refresh token in its family, including the one that
// replaced it. Requests that fail with this error receive HTTP 401.
var ErrInvalidRefreshToken error = invalidRefreshToken{}

type invalidRefreshToken struct{}

func (invalidRefreshToken) Error() string   { return "The refresh token is invalid." }
func (invalidRefreshToken) StatusCode() int { return http.StatusUnauthorized }

// errInvalidAccessToken rejects a bearer token that is missing, malformed,
// signed with the wrong key, expired, or not HS256. [Bearer] turns it into a
// guest so [Via] answers 401.
var errInvalidAccessToken = errors.New("auth: invalid access token")

// IssueTokens creates an access token and a refresh token for user. It does
// not check a password and does not start a session, so a stateless login
// handler verifies the password with [Validate] and then calls IssueTokens:
//
//	user, err := auth.Validate[models.User](r, form.Email, form.Password)
//	if err != nil {
//		return web.Fail(err)
//	}
//	if user == nil {
//		return web.Fail(auth.ErrUnauthenticated)
//	}
//	tokens, err := auth.IssueTokens(r, user)
//	if err != nil {
//		return web.Fail(err)
//	}
//
//	return web.JSON(tokens)
//
// The access token lasts 15 minutes. The refresh token lasts 30 days. IssueTokens
// returns [crypt.ErrMissingKey] when the application has no APP_KEY, and an
// error when the refresh_tokens table is missing. It panics if ctx has no
// application.
func IssueTokens[U any](ctx context.Context, user *U) (Tokens, error) {
	if user == nil {
		return Tokens{}, errors.New("auth: IssueTokens needs a user")
	}

	return issueTokens(ctx, fieldsOf(user).id(), "")
}

// RefreshTokens exchanges refreshToken for a new access token and a new
// refresh token. The presented refresh token stops working. Presenting it
// again revokes that token's family, so a stolen token that was already
// rotated cannot keep the session alive:
//
//	tokens, err := auth.RefreshTokens[models.User](r, form.RefreshToken)
//	if err != nil {
//		return web.Fail(err)
//	}
//
//	return web.JSON(tokens)
//
// RefreshTokens returns [ErrInvalidRefreshToken] when the token cannot be
// used, [crypt.ErrMissingKey] when the application has no APP_KEY, and an
// error when the user provider or the database fails. The type parameter is
// the user type the token was issued for. It panics if ctx has no application.
func RefreshTokens[U any](ctx context.Context, refreshToken string) (Tokens, error) {
	if refreshToken == "" {
		return Tokens{}, ErrInvalidRefreshToken
	}

	var issued Tokens
	invalid := false
	err := db.Transaction(ctx, func(ctx context.Context) error {
		row, err := findRefreshToken(ctx, refreshHash(refreshToken))
		if errors.Is(err, sql.ErrNoRows) {
			invalid = true

			return nil
		}
		if err != nil {
			return err
		}

		now := scope.Now(ctx)
		if row.RotatedAt != nil {
			invalid = true

			return revokeRefreshFamily(ctx, row.Family, now)
		}
		if row.RevokedAt != nil || !now.Before(row.ExpiresAt) {
			invalid = true

			return nil
		}

		user, err := usersOf[U](ctx, "email").Find(ctx, row.UserID)
		if err != nil {
			return err
		}
		if user == nil {
			invalid = true
			_, err = db.Table(refreshTokensTable).Where("id", "=", row.ID).WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": now})

			return err
		}

		// One exchange wins. A second exchange of this same token is reuse.
		n, err := db.Table(refreshTokensTable).
			Where("id", "=", row.ID).
			WhereNull("rotated_at").
			WhereNull("revoked_at").
			Update(ctx, db.Values{"rotated_at": now})
		if err != nil {
			return err
		}
		if n == 0 {
			invalid = true
			again, err := findRefreshToken(ctx, row.TokenHash)
			if err != nil {
				return err
			}
			if again.RotatedAt != nil {
				return revokeRefreshFamily(ctx, again.Family, now)
			}

			return nil
		}

		issued, err = issueTokens(ctx, row.UserID, row.Family)

		return err
	})
	if err != nil {
		return Tokens{}, err
	}
	if invalid {
		return Tokens{}, ErrInvalidRefreshToken
	}

	return issued, nil
}

// RevokeRefreshToken makes refreshToken unusable. Revoking an unknown or
// already revoked token does nothing. Revoking one token does not revoke the
// rest of its family; that happens when a rotated token is presented again.
// The access token that was issued with it keeps working until it expires.
func RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		return nil
	}
	_, err := db.Table(refreshTokensTable).
		Where("token_hash", "=", refreshHash(refreshToken)).
		WhereNull("revoked_at").
		Update(ctx, db.Values{"revoked_at": scope.Now(ctx)})

	return err
}

// Bearer is a request guard that reads Authorization: Bearer <access token>,
// checks the signature, algorithm, and expiry, and loads the user through the
// application's [Users] provider. Pass it to [Via]:
//
//	route.Middleware(auth.Via(auth.Bearer[models.User])).Get("/me", users.Me)
//
// Bearer returns nil, nil when the header is missing or the token is
// malformed, expired, or signed with another algorithm or key, so Via answers
// 401. It returns the provider's error when loading the user fails, and
// [crypt.ErrMissingKey] when the application has no APP_KEY.
func Bearer[U any](r *web.Request) (*U, error) {
	token := r.BearerToken()
	if token == "" {
		return nil, nil
	}
	id, err := verifyAccessToken(r.Context(), token)
	if err != nil {
		if errors.Is(err, errInvalidAccessToken) {
			return nil, nil
		}

		return nil, err
	}

	return usersOf[U](r.Context(), "email").Find(r.Context(), id)
}

// CreateRefreshTokenTable creates the refresh_tokens table. Register it in
// database/migrations/migrations.go the same way as the sessions table:
//
//	{Name: "2026_01_01_000000_create_refresh_tokens_table", Run: auth.CreateRefreshTokenTable}
//
// The table stores the SHA-256 hash of each refresh token, the user it belongs
// to, and the family that rotation chains together. It does not store a
// refresh token that a client can send.
func CreateRefreshTokenTable(ctx context.Context) error {
	return schema.Create(ctx, refreshTokensTable, func(table *schema.Blueprint) {
		table.ID()
		table.String("user_id").Index()
		table.String("family").Index()
		table.String("token_hash").Unique()
		table.Timestamp("expires_at")
		table.Timestamp("rotated_at").Nullable()
		table.Timestamp("revoked_at").Nullable()
		table.Timestamp("created_at")
	})
}

// refreshTokenRow is one stored refresh token. TokenHash is the SHA-256 hex
// of the secret the client holds.
type refreshTokenRow struct {
	ID        int64
	UserID    string
	Family    string
	TokenHash string
	ExpiresAt time.Time
	RotatedAt *time.Time
	RevokedAt *time.Time
}

// issueTokens stores a new refresh token and signs an access token for
// userID. An empty family starts a new family. The current application key
// signs the access token; previous keys are accepted by [verifyAccessToken]
// and never sign a new token.
func issueTokens(ctx context.Context, userID, family string) (Tokens, error) {
	if family == "" {
		family = rand.Text()
	}
	secret := rand.Text() + rand.Text()
	now := scope.Now(ctx)
	access, expiresAt, err := signAccessToken(ctx, userID, now.Add(accessLifetime))
	if err != nil {
		return Tokens{}, err
	}
	err = db.Table(refreshTokensTable).Insert(ctx, db.Values{
		"user_id":    userID,
		"family":     family,
		"token_hash": refreshHash(secret),
		"expires_at": now.Add(refreshLifetime),
		"created_at": now,
	})
	if err != nil {
		return Tokens{}, err
	}

	return Tokens{TokenType: "Bearer", AccessToken: access, RefreshToken: secret, ExpiresAt: expiresAt}, nil
}

func findRefreshToken(ctx context.Context, hash string) (refreshTokenRow, error) {
	return db.Table(refreshTokensTable).Where("token_hash", "=", hash).First[refreshTokenRow](ctx)
}

func revokeRefreshFamily(ctx context.Context, family string, now time.Time) error {
	_, err := db.Table(refreshTokensTable).Where("family", "=", family).WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": now})

	return err
}

func refreshHash(token string) string {
	sum := sha256.Sum256([]byte(token))

	return hex.EncodeToString(sum[:])
}

// accessHeader is the JWT header. Alg is fixed at issue time and checked
// again before the signature, so alg=none and every algorithm other than
// HS256 is rejected.
type accessHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// accessClaims is the JWT payload. Sub is the user's ID as text, the same
// form the session stores and [Users.Find] receives. Exp is a Unix timestamp.
// JTI makes two tokens issued in the same second distinct.
type accessClaims struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
	JTI string `json:"jti"`
}

// signAccessToken signs a JWT with the current application key, using that
// key as HMAC-SHA256 input the same way signed URLs do: the APP_KEY string,
// including its base64: prefix.
func signAccessToken(ctx context.Context, userID string, expires time.Time) (string, time.Time, error) {
	keys, err := signingKeys(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	exp := expires.Unix()
	header, err := json.Marshal(accessHeader{Alg: accessAlgorithm, Typ: "JWT"})
	if err != nil {
		return "", time.Time{}, err
	}
	payload, err := json.Marshal(accessClaims{Sub: userID, Exp: exp, JTI: rand.Text()})
	if err != nil {
		return "", time.Time{}, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature := base64.RawURLEncoding.EncodeToString(accessMAC(keys[0], encoded))

	return encoded + "." + signature, time.Unix(exp, 0), nil
}

// verifyAccessToken checks alg, the HMAC, and exp, and returns the user ID.
// It tries the current key and then each previous key, and it tries every key
// so the time taken does not say which one matched.
func verifyAccessToken(ctx context.Context, token string) (string, error) {
	keys, err := signingKeys(ctx)
	if err != nil {
		return "", err
	}
	headerPart, rest, ok := strings.Cut(token, ".")
	if !ok {
		return "", errInvalidAccessToken
	}
	payloadPart, signaturePart, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(signaturePart, ".") || headerPart == "" || payloadPart == "" || signaturePart == "" {
		return "", errInvalidAccessToken
	}

	headerJSON, err := base64.RawURLEncoding.DecodeString(headerPart)
	if err != nil {
		return "", errInvalidAccessToken
	}
	var header accessHeader
	if json.Unmarshal(headerJSON, &header) != nil || header.Alg != accessAlgorithm {
		return "", errInvalidAccessToken
	}
	signature, err := base64.RawURLEncoding.DecodeString(signaturePart)
	if err != nil {
		return "", errInvalidAccessToken
	}

	signingInput := headerPart + "." + payloadPart
	matched := false
	for _, key := range keys {
		if hmac.Equal(signature, accessMAC(key, signingInput)) {
			matched = true
		}
	}
	if !matched {
		return "", errInvalidAccessToken
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return "", errInvalidAccessToken
	}
	var claims struct {
		Sub string `json:"sub"`
		Exp *int64 `json:"exp"`
	}
	if json.Unmarshal(payloadJSON, &claims) != nil || claims.Sub == "" || claims.Exp == nil {
		return "", errInvalidAccessToken
	}
	if !scope.Now(ctx).Before(time.Unix(*claims.Exp, 0)) {
		return "", errInvalidAccessToken
	}

	return claims.Sub, nil
}

// signingKeys returns the application key and then each previous key. Signing
// uses the first key. An empty APP_KEY is [crypt.ErrMissingKey].
func signingKeys(ctx context.Context) ([]string, error) {
	cfg := config.From(ctx)
	if cfg.App.Key == "" {
		return nil, crypt.ErrMissingKey
	}
	keys := []string{cfg.App.Key}
	for _, key := range cfg.App.PreviousKeys {
		if key != "" {
			keys = append(keys, key)
		}
	}

	return keys, nil
}

func accessMAC(key, input string) []byte {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(input))

	return mac.Sum(nil)
}
