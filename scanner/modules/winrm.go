package modules

import (
	"context"
	"net/http"
	"time"

	"github.com/vflame6/bruter/utils"
)

// winrmIdentifyBody is a minimal WS-Man Identify request.
// It triggers authentication without executing any command.
const winrmIdentifyBody = `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">
  <s:Header/>
  <s:Body>
    <wsmid:Identify/>
  </s:Body>
</s:Envelope>`

var winrmProbe = httpProbe{
	method:      http.MethodPost,
	path:        "/wsman",
	body:        winrmIdentifyBody,
	contentType: "application/soap+xml;charset=UTF-8",
	accepted:    []int{http.StatusOK},
}

// WinRMHandler is an implementation of ModuleHandler for Windows Remote Management (WinRM).
// Default ports: 5985 (HTTP), 5986 (HTTPS).
// Uses HTTP Basic authentication against the /wsman endpoint.
func WinRMHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return winrmProbe.try(ctx, dialer, target, credential)
}
