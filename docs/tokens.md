# API Tokens

- [Introduction](#introduction)
- [The refresh token table](#the-refresh-token-table)
- [Issuing tokens](#issuing-tokens)
- [Protecting routes](#protecting-routes)
- [Refreshing tokens](#refreshing-tokens)
- [Revoking a refresh token](#revoking-a-refresh-token)
- [Testing](#testing)

<a name="introduction"></a>
## Introduction

Some clients cannot use a session cookie. A mobile app or another server sends a bearer token on each request instead. Laravel can issue that token for you: a JWT access token that lasts 15 minutes, and a refresh token that lasts 30 days.

The access token carries the user's ID, an expiry, and a unique id. It is signed with HMAC-SHA256 and your application key, the same key [signed URLs](urls.md#signed-urls) use. On every request Laravel checks the signature, requires the `HS256` algorithm, and rejects the token when it has expired. A token that says `alg=none`, or any algorithm other than `HS256`, is rejected.

The refresh token is a long random string. Laravel stores only its SHA-256 hash, so a leaked database does not contain a refresh token a client can send. Exchanging a refresh token returns a new access token and a new refresh token, and the previous refresh token stops working. Presenting that previous refresh token again revokes the whole chain of tokens that came from the same login.

Session login is unchanged. `auth.Attempt`, `auth.Login`, and `auth.Logout` still use the session, and these token routes stay stateless. Your application owns the routes. This package does not add pages for them.

<a name="the-refresh-token-table"></a>
## The refresh token table

Refresh tokens need a `refresh_tokens` table. Add it the same way you add the [sessions table](session.md#the-database-session-table). Generate a [migration](migrations.md), which `make:migration` also adds to the `All` list in `database/migrations/migrations.go`:

```shell
laravel make:migration create_refresh_tokens_table
```

Then call `auth.CreateRefreshTokenTable(ctx)` in the migration:

```go
// database/migrations/2026_01_01_000000_create_refresh_tokens_table.go
package migrations

import (
	"context"

	"go.laravel.com/auth"
)

func createRefreshTokensTable(ctx context.Context) error {
	return auth.CreateRefreshTokenTable(ctx)
}
```

You can also pass the helper directly as `Run` in `database/migrations/migrations.go`:

```go
{Name: "2026_01_01_000000_create_refresh_tokens_table", Run: auth.CreateRefreshTokenTable},
```

The table records the hash, the user, when the refresh token expires, and whether it has been rotated or revoked. It does not record the refresh token itself.

<a name="issuing-tokens"></a>
## Issuing tokens

Issue tokens after you have checked the password. On an API route there is no session, so use `auth.Validate` rather than `auth.Attempt`. `Validate` returns the user, or nil when the credentials do not match. `IssueTokens` then builds the pair:

```go
package tokens

import (
	"go.laravel.com/auth"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"app/models"
)

type Login struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (f *Login) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required, rule.Email),
		rule.Field(&f.Password, rule.Required),
	)
}

func Store(r *web.Request) *web.Response {
	form, err := r.Validate[Login]()
	if err != nil {
		return web.Fail(err)
	}

	user, err := auth.Validate[models.User](r, form.Email, form.Password)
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
}
```

The JSON body has `token_type`, `access_token`, `refresh_token`, and `expires_at`. `expires_at` is when the access token expires. The client sends `access_token` as `Authorization: Bearer`, and it keeps `refresh_token` for the refresh route below.

`IssueTokens` signs with the current `APP_KEY`. After you rotate that key, tokens already issued still verify while the old key remains in `APP_PREVIOUS_KEYS`, just as signed URLs do. New tokens are signed with the new key only.

<a name="protecting-routes"></a>
## Protecting routes

`auth.Bearer` reads the bearer access token, checks it, and loads the user through the same [user provider](authentication.md#finding-users-yourself) as session login. Protect the route with `auth.Via`, including on routes in the `api` group, which do not start a session:

```go
func API(route *routing.Router, cfg *config.Config) {
	route.Middleware(auth.Via(auth.Bearer[models.User])).Get("/me", users.Me)
}
```

A missing, expired, or invalid token makes `Bearer` return nil, and `auth.Via` answers 401. A token whose `alg` is `none` or anything other than `HS256` is invalid, including one that was signed with the application key under another algorithm. When the provider's `Find` returns nil, the request is also 401, so a user your provider leaves out cannot call the route.

Inside the handler the user is the usual logged-in user:

```go
func Me(r *web.Request) *web.Response {
	return web.JSON(r.User[models.User]())
}
```

`auth.Attempt`, `auth.Login`, `auth.Logout`, and `auth.UpdatePassword` return an error on these routes, because they need a session. Password resets and email verification still work, as they do for any other [request guard](authentication.md#stateless-authentication).

An access token keeps working until `expires_at`, including after its refresh token is revoked. That window is 15 minutes. Plan refresh and revocation around it.

<a name="refreshing-tokens"></a>
## Refreshing tokens

The refresh route is stateless. The client sends the refresh token it stored, and you return the new pair. Put this route outside `auth.Via`, because the access token may already have expired:

```go
type Refresh struct {
	RefreshToken string `json:"refresh_token"`
}

func (f *Refresh) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.RefreshToken, rule.Required))
}

func Update(r *web.Request) *web.Response {
	form, err := r.Validate[Refresh]()
	if err != nil {
		return web.Fail(err)
	}

	tokens, err := auth.RefreshTokens[models.User](r, form.RefreshToken)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(tokens)
}
```

`RefreshTokens` checks the hash, the expiry, and that this refresh token has not already been exchanged or revoked. It then marks the presented token rotated and returns a new access token and a new refresh token in the same family. The old refresh token no longer works.

If a client sends a refresh token that was already rotated, Laravel treats that as reuse. Every refresh token in that family is revoked, including the newest one. The next refresh fails with `auth.ErrInvalidRefreshToken`, which responds with 401 and the message "The refresh token is invalid." The same error is returned for an unknown, expired, or revoked refresh token. Ask the user to log in again and call `IssueTokens`.

Each login starts its own family. Revoking or reusing one login's refresh token leaves another device's tokens alone.

<a name="revoking-a-refresh-token"></a>
## Revoking a refresh token

`RevokeRefreshToken` marks one refresh token revoked, so it cannot be exchanged again. Call it from the logout route your application owns, and pass the refresh token the client still holds:

```go
func Destroy(r *web.Request) *web.Response {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := r.BindInto(&body); err != nil {
		return web.Fail(err)
	}
	if err := auth.RevokeRefreshToken(r, body.RefreshToken); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}
```

Revoking a token that is already unknown or already revoked does nothing. It does not revoke the rest of the family. Reuse of a rotated token is what revokes the family.

Changing a password still logs the user out of other sessions and "remember me" cookies. It does not revoke refresh tokens. Call `RevokeRefreshToken` when an API client should lose its refresh token too.

<a name="testing"></a>
## Testing

Issue a pair in the test and send the access token with `WithToken`. `WithToken` sets the `Authorization: Bearer` header. Travel the test clock to check expiry without sleeping:

```go
func TestClientsCallMeWithAnAccessToken(t *testing.T) {
	client := tests.New(t)
	user := client.Create(factories.User)

	tokens, err := auth.IssueTokens(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}

	client.WithToken(tokens.AccessToken).Get("/api/me").AssertOK()

	client.Travel(15*time.Minute + time.Second)
	client.WithToken(tokens.AccessToken).Get("/api/me").AssertUnauthorized()
}
```

`ActingAs` still skips the guard, as it does for any other request guard. To test refresh, post the refresh token to your refresh route and assert that the previous refresh token then fails. To test reuse, exchange a refresh token once, send that same refresh token again, and assert that the replacement refresh token also fails.
