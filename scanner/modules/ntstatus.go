package modules

import (
	"fmt"

	"github.com/vflame6/bruter/logger"
)

// Status codes a server refuses a logon with (MS-ERREF 2.3.1).
const (
	statusNoSuchUser         = 0xC0000064
	statusWrongPassword      = 0xC000006A
	statusLogonFailure       = 0xC000006D
	statusAccountRestriction = 0xC000006E
	statusInvalidLogonHours  = 0xC000006F
	statusInvalidWorkstation = 0xC0000070
	statusPasswordExpired    = 0xC0000071
	statusAccountDisabled    = 0xC0000072
	statusAccountExpired     = 0xC0000193
	statusPasswordMustChange = 0xC0000224
	statusAccountLockedOut   = 0xC0000234

	// SEC_E_LOGON_DENIED, the same refusal as the security package words it.
	secLogonDenied = 0x8009030C
)

// logonStatusVerdict turns the status a Windows logon was refused with into a
// handler result, for every protocol that carries one. Windows checks the
// password before it checks whether the account may log on, so several
// refusals are only ever given for the right password; those are reported as
// the valid credentials they are, with a line saying why the logon still
// failed.
func logonStatusVerdict(status uint32, where, account string) (bool, error) {
	switch status {
	case statusLogonFailure, statusWrongPassword, statusNoSuchUser, secLogonDenied:
		return false, nil

	case statusPasswordExpired, statusPasswordMustChange:
		logger.Successf("%s: %s password is correct but has expired or must be changed", where, account)
		return true, nil
	case statusAccountRestriction, statusInvalidLogonHours, statusInvalidWorkstation:
		logger.Successf("%s: %s password is correct, but the account may not log on here (blank password, logon hours or workstation restriction)", where, account)
		return true, nil

	case statusAccountDisabled, statusAccountExpired:
		logger.Failf("%s: account %s is disabled or expired", where, account)
		return false, nil
	case statusAccountLockedOut:
		logger.Failf("%s: account %s is locked out", where, account)
		return false, nil

	default:
		// Not a statement about the credential: NTLM turned off, a policy
		// restriction, a fault in the exchange. Counting it as a wrong
		// password would work through the whole wordlist unnoticed.
		return false, fmt.Errorf("the server refused the logon with status 0x%08X", status)
	}
}
