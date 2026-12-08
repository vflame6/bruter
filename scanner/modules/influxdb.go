package modules

import (
	"context"
	"net/http"
	"time"

	"github.com/vflame6/bruter/utils"
)

var influxDBProbe = httpProbe{
	method:   http.MethodGet,
	path:     "/query?q=SHOW+DATABASES",
	accepted: []int{http.StatusOK},
}

// InfluxDBHandler is an implementation of ModuleHandler for InfluxDB.
// Tests authentication against the /query endpoint using HTTP Basic auth.
// Works with InfluxDB 1.x (which uses Basic auth on HTTP API).
func InfluxDBHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return influxDBProbe.try(ctx, dialer, target, credential)
}

// InfluxDBNoAuthHandler checks if InfluxDB is accessible without authentication.
func InfluxDBNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return influxDBProbe.try(ctx, dialer, target, nil)
}
