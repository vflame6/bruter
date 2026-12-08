package modules

import (
	"context"
	"database/sql"
	"time"
)

// pingSQL makes the one logon attempt a database/sql handle is opened for: it
// pings db, which connects and logs on, and closes the handle whatever came
// of it. The ping has timeout to finish and ends early if ctx does.
//
// A ping that succeeds is an accepted credential. A ping that fails is put to
// refused, the module's own test for the server having turned the credential
// down; expired tells it that the ping's time was up, or the run cancelled, by
// the time the error came back. Any other failure is returned as it is.
func pingSQL(ctx context.Context, db *sql.DB, timeout time.Duration, refused func(err error, expired bool) bool) (bool, error) {
	defer func() { _ = db.Close() }()

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	err := db.PingContext(pingCtx)
	if err == nil {
		return true, nil
	}
	if refused(err, pingCtx.Err() != nil) {
		return false, nil
	}
	return false, err
}
