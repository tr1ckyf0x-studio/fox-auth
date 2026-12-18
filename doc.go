// Package foxauth gives a web service accounts and sign-in: by password, by passkey and through an
// OpenID Connect provider, with invites, sessions and people management.
//
// It is a library inside the service, not a server next to it, and it has no screens: Handler serves
// a JSON API under /api/auth/, and the service's own front end calls it.
//
// A service makes a store (package sqlite), gives it to New with a Config, mounts Handler, wraps its
// routes in Middleware, and then guards them with RequireUser and RequireAdmin or asks UserFrom who
// is there. SetupLink makes the first admin.
//
// Every route, setting and error code is described in the repository's README.
package foxauth
