package modules

import (
	"context"
	"net/http"
	"time"

	"github.com/vflame6/bruter/utils"
)

var couchDBProbe = httpProbe{
	method:   http.MethodGet,
	path:     "/_session",
	accepted: []int{http.StatusOK},
}

// CouchDBHandler is an implementation of ModuleHandler for Apache CouchDB.
// Tests HTTP Basic authentication against the /_session endpoint.
func CouchDBHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return couchDBProbe.try(ctx, dialer, target, credential)
}

// CouchDBNoAuthHandler checks if CouchDB is accessible without authentication (admin party mode).
func CouchDBNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return couchDBProbe.try(ctx, dialer, target, nil)
}
