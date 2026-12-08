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
// A ping that succeeds is an accepted credential. The error of one that fails
// is put to verdict, the module's reading of what the server answered.
func pingSQL(ctx context.Context, db *sql.DB, timeout time.Duration, verdict func(err error) (bool, error)) (bool, error) {
	defer func() { _ = db.Close() }()

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	err := db.PingContext(pingCtx)
	if err == nil {
		return true, nil
	}
	return verdict(err)
}
