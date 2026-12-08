package modules

import (
	"context"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/vflame6/bruter/utils"
)

// SNMPHandler is an implementation of ModuleHandler for SNMP community string brute-force.
// It speaks SNMP v2c.
//
// NOTE: SNMP uses UDP; proxy support is unavailable for this module.
//
// credential.Password is the community string. Community-based SNMP has no
// user names, so credential.Username is ignored.
func SNMPHandler(ctx context.Context, _ *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	g := &gosnmp.GoSNMP{
		Target:    target.IP.String(),
		Port:      uint16(target.Port), // port fits in uint16 by construction
		Community: credential.Password,
		Version:   gosnmp.Version2c,
		Timeout:   timeout,
		Retries:   1,
		Context:   ctx,
	}

	if err := g.Connect(); err != nil {
		return false, err
	}
	defer func() { _ = g.Conn.Close() }()

	result, err := g.Get([]string{"1.3.6.1.2.1.1.1.0"}) // sysDescr
	if err == nil && len(result.Variables) > 0 {
		return true, nil
	}
	// No response or empty result = wrong community string or device filtered SNMP.
	return false, nil
}
