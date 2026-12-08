package modules

import (
	"context"
	"net/http"
	"time"

	"github.com/vflame6/bruter/utils"
)

// The request is for /. Where that redirects within the site, as applications
// often do towards a landing page, the redirect is followed with the
// credential attached and the page it leads to is what gets judged.
var httpBasicProbe = httpProbe{
	method:   http.MethodGet,
	path:     "/",
	accepted: []int{http.StatusOK},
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
