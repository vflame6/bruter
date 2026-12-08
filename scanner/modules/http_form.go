package modules

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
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
//
// It posts the login form and then does what a browser would: follows the
// redirect a login usually answers with, carrying the cookies it was given, and
// judges the page it ends up on. The cookies belong to this one attempt.
//
// The form is described by the --form-* flags, which reach the handler as
// target extras:
//
//	bruter http-form -t target:80 -u admin -p passwords.txt \
//	  --form-path /login --form-user username --form-pass password \
//	  --form-fail "Invalid credentials"
//
// --form-success or --form-fail names text whose presence on that final page
// settles the outcome. Without either, the logon counts as accepted when the
// application moved on to a different page and as refused when it sent the
// browser back to the form; a response that does neither is an error, because
// it could mean either.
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

	jar, err := cookiejar.New(nil)
	if err != nil {
		return false, err
	}
	client := targetClient(dialer, jar)

	// Note whether the application answered the form with a redirect.
	redirected := false
	policy := client.CheckRedirect
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		redirected = true
		return policy(next, via)
	}

	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return false, err
	}
	body := string(bodyBytes)

	// resp is the last response of the attempt: the page after any redirects.
	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return false, nil
	case formSuccess != "":
		return strings.Contains(body, formSuccess), nil
	case formFail != "":
		return !strings.Contains(body, formFail), nil
	case redirected:
		// No marker to look for: being sent back to the form is a refusal,
		// being sent anywhere else is a logon.
		return resp.Request.URL.Path != req.URL.Path, nil
	default:
		return false, fmt.Errorf("cannot tell a successful login from a failed one (HTTP %d, no redirect): describe the form with --form-fail or --form-success", resp.StatusCode)
	}
}
