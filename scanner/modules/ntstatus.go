package modules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/vflame6/bruter/logger"
)

// Status codes a server refuses a logon with (MS-ERREF 2.3.1).
const (
	statusNoSuchUser          = 0xC0000064
	statusWrongPassword       = 0xC000006A
	statusLogonFailure        = 0xC000006D
	statusAccountRestriction  = 0xC000006E
	statusInvalidLogonHours   = 0xC000006F
	statusInvalidWorkstation  = 0xC0000070
	statusPasswordExpired     = 0xC0000071
	statusAccountDisabled     = 0xC0000072
	statusLogonTypeNotGranted = 0xC000015B
	statusAccountExpired      = 0xC0000193
	statusPasswordMustChange  = 0xC0000224
	statusAccountLockedOut    = 0xC0000234

	// SEC_E_LOGON_DENIED, the same refusal as the security package words it.
	secLogonDenied = 0x8009030C
)

// adBindReason finds the reason a domain controller gives for a bind it
// turned down, in the diagnostic message of the LDAP result: "80090308:
// LdapErr: DSID-0C090447, comment: AcceptSecurityContext error, data 52e,
// v3839". The reason is a Win32 error code in hex.
var adBindReason = regexp.MustCompile(`AcceptSecurityContext error, data ([0-9a-fA-F]+)`)

// adBindStatus is the logon status behind each of those reasons.
var adBindStatus = map[string]uint32{
	"525": statusNoSuchUser,
	"52e": statusLogonFailure,
	"530": statusInvalidLogonHours,
	"531": statusInvalidWorkstation,
	"532": statusPasswordExpired,
	"533": statusAccountDisabled,
	"701": statusAccountExpired,
	"773": statusPasswordMustChange,
	"775": statusAccountLockedOut,
}

// adBindVerdict reads a bind that a directory turned down as
// invalidCredentials. A domain controller says so for every logon that
// fails and tells its reasons apart in the message; any other directory, and
// a reason this does not know, leave it at a refusal.
func adBindVerdict(diagnostic, where, account string) (bool, error) {
	reason := adBindReason.FindStringSubmatch(diagnostic)
	if reason == nil {
		return false, nil
	}
	status, known := adBindStatus[strings.ToLower(reason[1])]
	if !known {
		return false, nil
	}
	return logonStatusVerdict(status, where, account)
}

// logonStatusVerdict turns the status a Windows logon was refused with into a
// handler result, for every protocol that carries one. Windows checks the
// password before it checks whether the account may log on, so several
// refusals are only ever given for the right password; those are reported as
// the valid credentials they are, with a line saying why the logon still
// failed. A disabled account is among them: with a wrong password it gets
// the logon failure of any other account.
//
// A locked account is the exception. It is turned down before the password
// is looked at, which leaves the password untested.
func logonStatusVerdict(status uint32, where, account string) (bool, error) {
	switch status {
	case statusLogonFailure, statusWrongPassword, statusNoSuchUser, secLogonDenied:
		return false, nil

	case statusPasswordExpired, statusPasswordMustChange:
		logger.Successf("%s: %s password is correct but has expired or must be changed", where, account)
		return true, nil
	case statusInvalidLogonHours, statusInvalidWorkstation, statusLogonTypeNotGranted:
		logger.Successf("%s: %s password is correct, but the account may not log on here (logon hours, workstation or logon type restriction)", where, account)
		return true, nil

	case statusAccountRestriction:
		// Not one of the above, although it reads like them. A domain
		// controller answers every NTLM logon of a member of Protected Users
		// with it, whatever the password, so it cannot be told from a wrong
		// one. Said once per account: its passwords cannot be tested this way.
		warnOnce("restricted/"+where+"/"+account, "%s: %s is refused NTLM logons outright (account restriction, as for Protected Users); its passwords cannot be tested this way", where, account)
		return false, nil

	case statusAccountDisabled, statusAccountExpired:
		logger.Successf("%s: %s password is correct, but the account is disabled or has expired", where, account)
		return true, nil

	case statusAccountLockedOut:
		warnOnce("locked/"+where+"/"+account, "%s: account %s is locked out; the server answers so whatever the password, and its passwords are not tested while that lasts", where, account)
		return false, fmt.Errorf("account %s is locked out, status 0x%08X (%w)", account, status, ErrAccountLocked)

	default:
		// Not a statement about the credential: NTLM turned off, a policy
		// restriction, a fault in the exchange. Counting it as a wrong
		// password would work through the whole wordlist unnoticed.
		return false, fmt.Errorf("the server refused the logon with status 0x%08X", status)
	}
}
