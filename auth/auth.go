// Package auth handles user authentication, route protection, authorization
// policies, password resets, email verification, and API access tokens.
//
// Append the [Session] middleware to the web middleware group after
// StartSession to authenticate users with the session:
//
//	m.Web.Append(auth.Session[models.User]{})
//
// Handlers log users in with [Attempt] or [Login], inspect the current user
// with r.User, and log users out with [Logout]. Code below the handler reads
// the authenticated user from context with [User]. Protect routes with
// [Authenticate] or [Via], and check permissions with [Can] and [Authorize]
// using plain policy functions:
//
//	func UpdatePost(post *models.Post) auth.Ability[models.User] {
//		return func(_ context.Context, user *models.User) error {
//			return auth.Allow(user.ID == post.UserID)
//		}
//	}
//
//	if err := auth.Authorize(r, policies.UpdatePost(&post)); err != nil {
//		return web.Fail(err)
//	}
//
// Your user type is a struct, usually a model, with an ID field, a Password
// field holding the bcrypt hash, and a RememberToken field of type string or
// *string. Email verification also reads Email and EmailVerifiedAt (or a
// boolean EmailVerified field).
//
// API routes stay stateless. [IssueTokens] creates a JWT access token and a
// refresh token, [Bearer] reads the access token for [Via], and
// [RefreshTokens] rotates the refresh token. Session login is unchanged.
package auth

import (
	"context"
	"fmt"
	"net/http"
	"reflect"

	"go.laravel.com/internal/authguard"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// current is what the request's guard does for code that doesn't name the
// user type, such as middleware.
type current interface {
	userID() string
	attempt(ctx context.Context, login, password string, remember bool) error
	logout(ctx context.Context) error
	updatePassword(ctx context.Context, password string) error
	checkPassword(password string) bool
	emailVerified() (verified, loggedIn bool)
}

// User returns a copy of the authenticated user from ctx, or nil if the
// visitor is a guest. Specify your user struct type as the type parameter:
//
//	func Greeting(ctx context.Context) string {
//		if user := auth.User[models.User](ctx); user != nil {
//			return "Welcome back, " + user.Name
//		}
//
//		return "Welcome"
//	}
//
// Event listeners receive the context that dispatched the event, so they can
// read the dispatching user directly. Queued jobs, commands, and scheduled
// tasks have no authenticated user until you attach one with [WithUser].
// User panics if ctx has no authentication guard or if the guard authenticates
// a different user type than U.
func User[U any](ctx context.Context) *U {
	return guardOf[U](ctx).User().(*U)
}

// Check reports whether a user is authenticated in ctx. It panics if ctx has
// no authentication guard.
func Check(ctx context.Context) bool {
	return currentOf(ctx).userID() != ""
}

// ID returns the authenticated user's ID as text, or an empty string for a
// guest or a context without authentication (such as a background job). The
// rate-limiting middleware uses ID to key per-user limits.
func ID(ctx context.Context) string {
	g, ok := find(ctx)
	if !ok {
		return ""
	}

	return g.userID()
}

// Authenticated returns nil when a user is authenticated in ctx, or
// [ErrUnauthenticated] for a guest. Use it in a form's Authorize method to
// allow any signed-in user to submit the form:
//
//	func (UpdatePassword) Authorize(r *web.Request) error {
//		return auth.Authenticated(r)
//	}
//
// Authenticated panics if ctx has no authentication guard.
func Authenticated(ctx context.Context) error {
	if Check(ctx) {
		return nil
	}

	return ErrUnauthenticated
}

// ErrUnauthenticated is returned when a guest attempts to access a resource
// that requires an authenticated user. Requests expecting JSON receive HTTP
// 401 Unauthorized. Browser requests redirect to the route named "login" when
// one is registered, and GET requests save the target URL in the session so
// [RedirectIntended] can return the user there after login.
var ErrUnauthenticated error = unauthenticated{}

type unauthenticated struct{}

func (unauthenticated) Error() string   { return "Unauthenticated." }
func (unauthenticated) StatusCode() int { return http.StatusUnauthorized }

func (unauthenticated) Respond(r *web.Request) *web.Response {
	if r.ExpectsJSON() || !urls.Has(r, "login") {
		return nil
	}
	rememberIntended(r)

	return web.RedirectRoute("login")
}

// guardOf returns the request's guard for users of type U. It panics when
// there is none, or when it logs in users of another type, since either is
// a mistake in the program.
func guardOf[U any](ctx context.Context) *guard[U] {
	c, ok := find(ctx)
	if !ok {
		panic(fmt.Sprintf("auth: ctx has no authentication for %s: on a route, append auth.Session[%[1]s]{} to the web middleware group, after StartSession, or protect the route with auth.Via; %s", typeName[U](), noUserOutsideRequests))
	}
	g, ok := c.(*guard[U])
	if !ok {
		panic(fmt.Sprintf("auth: this route's authentication logs in %s, not %s", reflect.TypeOf(c).Elem().Name(), typeName[U]()))
	}

	return g
}

// currentOf returns the request's guard. It panics when there is none.
func currentOf(ctx context.Context) current {
	c, ok := find(ctx)
	if !ok {
		panic("auth: ctx has no authentication: on a route, append auth.Session to the web middleware group, after StartSession, or protect the route with auth.Via; " + noUserOutsideRequests)
	}

	return c
}

// noUserOutsideRequests ends the panic for a context without
// authentication.
const noUserOutsideRequests = "a queued job, a command, and a scheduled task have no logged-in user, so pass one with auth.WithUser(ctx, &user)"

// find returns the guard of the innermost middleware or WithUser call.
func find(ctx context.Context) (current, bool) {
	c, ok := authguard.Find(ctx).(current)

	return c, ok
}

// WithUser returns a copy of ctx with user set as the authenticated user,
// without requiring a session or running a request guard. Use it in queued
// jobs, console commands, or handlers to invoke shared code that calls [User]
// or [Authorize]:
//
//	func (j PublishPost) Handle(ctx context.Context) error {
//		return posts.Publish(auth.WithUser(ctx, &j.Author), &j.Post)
//	}
//
// Test helpers such as laraveltest's ActingAs also use WithUser to send
// requests as a specific user.
func WithUser[U any](ctx context.Context, user *U) context.Context {
	return authguard.With(ctx, &guard[U]{user: user, acting: true})
}

// actingAs returns the user WithUser logged in, when it's a U.
func actingAs[U any](ctx context.Context) (*U, bool) {
	g, ok := authguard.Find(ctx).(*guard[U])
	if !ok || !g.acting {
		return nil, false
	}

	return g.currentUser(), true
}

func typeName[U any]() string {
	return reflect.TypeFor[U]().String()
}
