package modules

import (
	"context"
	"net/http"
	"time"

	"github.com/vflame6/bruter/utils"
)

// OPTIONS is answered by the WebDAV layer without touching a repository path.
// 207 is Multi-Status, which mod_dav_svn also uses for an allowed request.
var svnProbe = httpProbe{
	method:   http.MethodOptions,
	path:     "/",
	accepted: []int{http.StatusOK, http.StatusNoContent, http.StatusMultiStatus},
}

// SVNHandler is an implementation of ModuleHandler for Subversion over HTTP/WebDAV.
// Tests HTTP Basic authentication against an SVN server using the OPTIONS method.
// Supports plain HTTP and HTTPS.
func SVNHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return svnProbe.try(ctx, dialer, target, credential)
}

// SVNNoAuthHandler checks if an SVN repository allows anonymous access.
func SVNNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return svnProbe.try(ctx, dialer, target, nil)
}
