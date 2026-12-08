package modules

import (
	"context"
	"net/http"
	"time"

	"github.com/vflame6/bruter/utils"
)

var elasticsearchProbe = httpProbe{
	method:   http.MethodGet,
	path:     "/_cluster/health",
	accepted: []int{http.StatusOK},
}

// ElasticsearchHandler is an implementation of ModuleHandler for Elasticsearch.
// Tests HTTP Basic authentication against the /_cluster/health endpoint.
func ElasticsearchHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return elasticsearchProbe.try(ctx, dialer, target, credential)
}

// ElasticsearchNoAuthHandler checks if Elasticsearch is accessible without authentication.
func ElasticsearchNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return elasticsearchProbe.try(ctx, dialer, target, nil)
}
