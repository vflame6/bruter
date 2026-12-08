package modules

import (
	"context"
	"net/http"
	"time"

	"github.com/vflame6/bruter/utils"
)

// A redirect counts as access granted: applications commonly answer an
// authenticated request for / by sending the browser on to a landing page.
var httpBasicProbe = httpProbe{
	method:   http.MethodGet,
	path:     "/",
	accepted: []int{http.StatusOK, http.StatusFound},
}

// HTTPBasicHandler is an implementation of ModuleHandler for HTTP Basic Authentication.
// Supports plain HTTP (port 80) and HTTPS (port 443).
func HTTPBasicHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return httpBasicProbe.try(ctx, dialer, target, credential)
}

// HTTPBasicNoAuthHandler checks if a web endpoint is accessible without authentication.
func HTTPBasicNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return httpBasicProbe.try(ctx, dialer, target, nil)
}
