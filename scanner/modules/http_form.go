package modules

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// Target.Extra keys through which the scanner hands the --form-* options to
// HTTPFormHandler, and what the handler assumes for the ones left unset.
const (
	FormPathKey    = "form_path"
	FormUserKey    = "form_user"
	FormPassKey    = "form_pass"
	FormFailKey    = "form_fail"
	FormSuccessKey = "form_success"
	FormExtraKey   = "form_extra"

	DefaultFormPath = "/login"
	DefaultFormUser = "username"
	DefaultFormPass = "password"
)

// HTTPFormHandler is an implementation of ModuleHandler for HTTP form-based authentication.
// It posts the login form and reads the outcome from the response.
//
// The form is described by the --form-* flags, which reach the handler as
// target extras:
//
//	bruter http-form -t target:80 -u admin -p passwords.txt \
//	  --form-path /login --form-user username --form-pass password \
//	  --form-fail "Invalid credentials"
//
// --form-success or --form-fail names text whose presence in the response
// settles the outcome. Without either, a redirect is read as a successful
// login, and a plain 200 is reported as an error because it could be either.
func HTTPFormHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	extra := func(key, fallback string) string {
		if value, ok := target.GetExtra(key); ok && value != "" {
			return value
		}
		return fallback
	}
	formPath := extra(FormPathKey, DefaultFormPath)
	formUser := extra(FormUserKey, DefaultFormUser)
	formPass := extra(FormPassKey, DefaultFormPass)
	formFail := extra(FormFailKey, "")
	formSuccess := extra(FormSuccessKey, "")
	formExtra := extra(FormExtraKey, "")

	// Build form data.
	formData := url.Values{}
	formData.Set(formUser, credential.Username)
	formData.Set(formPass, credential.Password)

	// Add extra parameters.
	if formExtra != "" {
		extraParams, err := url.ParseQuery(formExtra)
		if err == nil {
			for k, vals := range extraParams {
				for _, v := range vals {
					formData.Set(k, v)
				}
			}
		}
	}

	req, err := newTargetRequest(ctx, target, http.MethodPost, formPath, strings.NewReader(formData.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := dialer.HTTPClient.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	// Read response body.
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return false, err
	}
	body := string(bodyBytes)

	// Check success condition.
	if formSuccess != "" {
		if strings.Contains(body, formSuccess) {
			return true, nil
		}
		return false, nil
	}

	// Check failure condition.
	if formFail != "" {
		if strings.Contains(body, formFail) {
			return false, nil
		}
		return true, nil
	}

	// Fallback: 302 redirect often means successful login.
	if resp.StatusCode == 302 || resp.StatusCode == 301 || resp.StatusCode == 303 {
		return true, nil
	}
	if resp.StatusCode == 200 {
		// No fail/success string provided and 200 returned — ambiguous.
		return false, fmt.Errorf("cannot determine auth result without --form-fail or --form-success")
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return false, nil
	}

	return false, nil
}
