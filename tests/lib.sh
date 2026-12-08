#!/usr/bin/env bash
# Shared plumbing for the integration scripts in this directory.
#
# Every script checks one module against a real service: it starts the service
# in a local container, runs bruter against it and asserts on the result lines.
# A script sources this file first and uses its functions for the rest:
#
#	. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
#
#	start_container db 5432 -e POSTGRES_PASSWORD=12345678 postgres
#	wait_exec db pg_isready -h 127.0.0.1
#	addr="$(container_addr db)"
#
#	run_bruter postgres -t "$addr" -u postgres -p "$PASSWORDS"
#	expect_only "[postgres] $addr [postgres] [12345678]"
#
# Containers are published on 127.0.0.1 only, on a host port Docker picks, so
# scripts collide neither with each other nor with services on the machine.
# They are removed when the script exits, however it exits; images stay cached.
# A script exits non-zero unless every assertion held, and one that asserts
# nothing fails. Anything a script left behind after a crash of the shell
# itself shows up in `docker ps -a --filter label=bruter-test`.
#
# Environment:
#	BRUTER_BIN     bruter binary to test (default: `go run .` in the repository)
#	READY_TIMEOUT  seconds a service may take to become ready (default 120)
#	RUN_TIMEOUT    seconds one bruter run may take (default 300)
#
# Written for the bash 3.2 that macOS ships.

set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$TESTS_DIR/.." && pwd)"

# The shared wordlists. Both are small on purpose: a few wrong guesses around
# the credentials the scripts set up.
# shellcheck disable=SC2034  # for the scripts, like ROOT_DIR
USERNAMES="$TESTS_DIR/usernames.txt" PASSWORDS="$TESTS_DIR/passwords.txt"

: "${READY_TIMEOUT:=120}" "${RUN_TIMEOUT:=300}"

_script="$(basename "$0" .sh)"
_containers=() # Docker names of the containers this script started
_temp_dirs=()  # directories made by temp_dir
_results=""    # file holding the result lines of the last run_bruter
_console=""    # file holding what the last run_bruter printed
_runs=0
_assertions=0
_bruter_pid=""
_watchdog_pid=""

# fail MESSAGE ends the script with a failure.
fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# _kill_tree SIGNAL PID signals a process and its children. The children matter
# under `go run`, where bruter is a child of the go command.
_kill_tree() {
	pkill "-$1" -P "$2" >/dev/null 2>&1 || true
	kill "-$1" "$2" >/dev/null 2>&1 || true
}

# _cleanup is the EXIT trap: it removes every container and temporary directory
# the script registered and prints the verdict. After a failure it first shows
# what the services logged.
_cleanup() {
	local status=$? container
	trap - EXIT HUP INT TERM
	set +e

	# An interrupted run: neither bruter nor its watchdog may outlive the script.
	[[ -z "$_watchdog_pid" ]] || _kill_tree KILL "$_watchdog_pid"
	[[ -z "$_bruter_pid" ]] || _kill_tree KILL "$_bruter_pid"

	if ((status == 0 && _assertions == 0)); then
		echo "FAIL: the script asserted nothing" >&2
		status=1
	fi

	for container in ${_containers[@]+"${_containers[@]}"}; do
		if ((status != 0)) && docker container inspect "$container" >/dev/null 2>&1; then
			echo "--- last log lines of $container" >&2
			docker logs --tail 40 "$container" 2>&1 | sed 's/^/    /' >&2
		fi
		# -v takes the anonymous volumes the image declares with it.
		docker rm -f -v "$container" >/dev/null 2>&1
	done
	((${#_temp_dirs[@]} == 0)) || rm -rf "${_temp_dirs[@]}"

	if ((status == 0)); then
		echo "PASS: tests/$_script.sh"
	else
		echo "FAIL: tests/$_script.sh (exit status $status)" >&2
	fi
	exit "$status"
}
trap _cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# temp_dir VAR makes a temporary directory, removed on exit, and stores its
# path in the variable named VAR.
temp_dir() {
	local _made
	_made="$(mktemp -d)"
	_temp_dirs+=("$_made")
	printf -v "$1" '%s' "$_made"
}

# build_image TAG builds the Dockerfile on stdin, without a build context, as
# the image TAG. Like a pulled image it stays behind as a cache for next time.
build_image() {
	echo "+ docker build -t $1" >&2
	docker build -q -t "$1" - >/dev/null
}

# container_name NAME prints the Docker name of the container started as NAME.
container_name() {
	echo "bruter-$_script-$1-$$"
}

# start_container NAME PORT[/udp] [DOCKER RUN OPTION...] IMAGE [COMMAND...]
# starts a container and registers it for removal. PORT is the container port
# of the service; it is published on 127.0.0.1, on a host port Docker picks
# (see container_addr). Do not pass -p: nothing may listen on another address.
start_container() {
	local name=$1 port=$2 container
	shift 2
	container="$(container_name "$name")"
	# Registered first, so that a container Docker created but could not
	# start is removed as well.
	_containers+=("$container")
	echo "+ docker run -p 127.0.0.1::$port $*" >&2
	docker run -d --name "$container" --label bruter-test="$_script" -p "127.0.0.1::$port" "$@" >/dev/null
}

# container_addr NAME [PORT[/udp]] prints the 127.0.0.1:HOSTPORT a container
# port is published on: the port given to start_container unless PORT says
# otherwise.
container_addr() {
	local mapping
	# Docker prints "5432/tcp -> 127.0.0.1:49153", or the address alone when
	# it is asked about one port.
	mapping="$(docker port "$(container_name "$1")" ${2+"$2"} | head -n 1)"
	mapping="${mapping##* }"
	[[ "$mapping" == 127.0.0.1:* ]] || fail "container $1 publishes no port on 127.0.0.1 (docker port: ${mapping:-nothing})"
	echo "$mapping"
}

# container_exec NAME COMMAND... runs a command inside a container. Its stdin
# is passed on, so a here-document reaches the command.
container_exec() {
	local name=$1
	shift
	docker exec -i "$(container_name "$name")" "$@"
}

# wait_for NAME COMMAND... retries COMMAND once a second until it succeeds,
# which is what tells a script that the service in container NAME is ready.
# It gives up after READY_TIMEOUT seconds, or at once if the container has
# stopped; the script then fails and the container's log is shown.
wait_for() {
	local name=$1 container output="" started=$SECONDS
	shift
	container="$(container_name "$name")"
	echo "+ waiting for $name: $*" >&2
	until output="$("$@" 2>&1 </dev/null)"; do
		if [[ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" != true ]]; then
			fail "container $name stopped before its service was ready"
		fi
		if ((SECONDS - started >= READY_TIMEOUT)); then
			fail "$name was not ready after ${READY_TIMEOUT}s; the last probe said: ${output:-nothing}"
		fi
		sleep 1
	done
}

# wait_exec NAME COMMAND... waits until COMMAND succeeds inside the container.
# With the service's own client as COMMAND this is the most reliable probe.
wait_exec() {
	wait_for "$1" container_exec "$@"
}

# wait_log NAME REGEX waits until the container has logged a line matching the
# extended regular expression REGEX.
wait_log() {
	wait_for "$1" _logged "$1" "$2"
}

_logged() {
	# Not grep -q: it stops reading at the first match, and under pipefail
	# the broken pipe that gives docker would fail the probe.
	docker logs "$(container_name "$1")" 2>&1 | grep -E -- "$2" >/dev/null
}

# wait_banner NAME REGEX [PORT] waits until the service greets a new connection
# to its published port with a line matching REGEX. Docker accepts connections
# to a published port before the service listens, so only the greeting counts.
wait_banner() {
	wait_for "$1" _greets "$(container_addr "$1" ${3+"$3"})" "$2"
}

_greets() (
	exec 3<>"/dev/tcp/${1%:*}/${1##*:}" || exit 1
	IFS= read -r -t 3 line <&3 || exit 1
	echo "$line"
	[[ "$line" =~ $2 ]]
)

# run_bruter ARGS... runs bruter in debug mode and keeps its result lines for
# the assertions below. The script fails if bruter exits non-zero or is still
# running after RUN_TIMEOUT seconds.
run_bruter() {
	local status=0
	_loopback_only "$@"
	[[ -n "${_results_dir:-}" ]] || temp_dir _results_dir
	_runs=$((_runs + 1))
	_results="$_results_dir/run-$_runs.txt"
	_console="$_results_dir/run-$_runs.log"

	# What bruter prints is kept for expect_said, and shown once it is done.
	echo "+ bruter $* -D" >&2
	if [[ -n "${BRUTER_BIN:-}" ]]; then
		"$BRUTER_BIN" "$@" -D -o "$_results" >"$_console" 2>&1 &
	else
		(cd "$ROOT_DIR" && exec go run . "$@" -D -o "$_results") >"$_console" 2>&1 &
	fi
	_bruter_pid=$!

	# The watchdog. bruter exits cleanly on SIGTERM, so its exit status cannot
	# say that it was stopped; the marker file does.
	(
		sleep "$RUN_TIMEOUT" && : >"$_results.timed-out" &&
			_kill_tree TERM "$_bruter_pid" && sleep 5 && _kill_tree KILL "$_bruter_pid"
	) >/dev/null 2>&1 &
	_watchdog_pid=$!

	wait "$_bruter_pid" || status=$?
	_bruter_pid=""
	_kill_tree TERM "$_watchdog_pid"
	wait "$_watchdog_pid" 2>/dev/null || true
	_watchdog_pid=""
	cat "$_console"

	[[ ! -e "$_results.timed-out" ]] || fail "bruter was still running after ${RUN_TIMEOUT}s and was stopped"
	((status == 0)) || fail "bruter exited with status $status"
}

# run_bruter_inside NAME ARGS... runs bruter inside the container NAME, as
# root, and keeps its result lines for the assertions like run_bruter does.
# It is for services that judge a client by its source port, which Docker's
# port publishing replaces: from inside, the service sees the client as it
# is. The target is the service's own port there, as -t 127.0.0.1:PORT.
#
# bruter is built from the working tree for the container's platform
# (BRUTER_BIN is a binary for this machine and is not used), and an argument
# that names a file here, such as a wordlist, is copied in.
run_bruter_inside() {
	local name=$1 container arg arch status=0 args=()
	shift
	container="$(container_name "$name")"
	_loopback_only "$@"
	[[ -n "${_results_dir:-}" ]] || temp_dir _results_dir
	_runs=$((_runs + 1))
	_results="$_results_dir/run-$_runs.txt"
	_console="$_results_dir/run-$_runs.log"

	if [[ ! -x "$_results_dir/bruter-linux" ]]; then
		arch="$(docker exec "$container" uname -m)"
		case "$arch" in
		aarch64 | arm64) arch=arm64 ;;
		x86_64) arch=amd64 ;;
		*) fail "no bruter build for a container of architecture $arch" ;;
		esac
		echo "+ go build for linux/$arch" >&2
		(cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$_results_dir/bruter-linux" .)
	fi
	docker cp "$_results_dir/bruter-linux" "$container:/usr/local/bin/bruter" >/dev/null

	for arg in "$@"; do
		if [[ -f "$arg" ]]; then
			docker cp "$arg" "$container:/tmp/$(basename "$arg")" >/dev/null
			arg="/tmp/$(basename "$arg")"
		fi
		args+=("$arg")
	done

	echo "+ [inside $name] bruter ${args[*]} -D" >&2
	docker exec "$container" timeout "$RUN_TIMEOUT" bruter "${args[@]}" -D -o "/tmp/bruter-run-$_runs.txt" >"$_console" 2>&1 || status=$?
	cat "$_console"
	((status == 0)) || fail "bruter exited with status $status inside $name"
	docker cp "$container:/tmp/bruter-run-$_runs.txt" "$_results" >/dev/null
}

# _loopback_only ARGS... refuses a bruter command line that names a target
# outside 127.0.0.1: the scripts attack the containers they started and
# nothing else.
_loopback_only() {
	local arg previous="" seen="" loopback='^(,127\.0\.0\.1:[0-9]+)+$'
	for arg in "$@"; do
		if [[ "$previous" == -t || "$previous" == --target ]]; then
			seen=yes
			[[ ",$arg" =~ $loopback ]] || fail "refusing to run bruter against $arg: the tests target 127.0.0.1:PORT only"
		fi
		previous=$arg
	done
	[[ -n "$seen" ]] || fail "run_bruter wants the target as -t 127.0.0.1:PORT"
}

# The assertions read the file bruter writes with -o: one line per result, as
# "[module] IP:PORT [username] [password]", or with the name of the check in
# place of the module for a --vulns finding. expect_only is the one to reach
# for; expect_hit and expect_no_hit are for a run whose whole result cannot be
# pinned down. expect_said and expect_not_said read what bruter printed, and
# expect_same compares anything else a script has looked up.

# expect_only [LINE...] holds when the results of the last run are exactly the
# given lines, in any order; a line bruter printed twice counts once. Without
# arguments: when there are no results.
expect_only() {
	local expected="" actual
	_need_run
	(($# == 0)) || expected="$(printf '%s\n' "$@" | sort -u)"
	actual="$(sort -u "$_results")"
	[[ "$expected" == "$actual" ]] || _mismatch "expected exactly:" "${expected:-(nothing)}"
	_held "bruter reported exactly: ${expected:-(nothing)}"
}

# expect_hit LINE... holds when every LINE is a result of the last run.
expect_hit() {
	local line
	_need_run
	for line in "$@"; do
		grep -Fxq -- "$line" "$_results" || _mismatch "expected:" "$line"
		_held "bruter reported: $line"
	done
}

# expect_no_hit TEXT... holds when no result of the last run contains TEXT: a
# whole line, or a part of one such as an address or "[user] [password]".
expect_no_hit() {
	local text
	_need_run
	for text in "$@"; do
		! grep -Fq -- "$text" "$_results" || _mismatch "expected no result with:" "$text"
		_held "bruter reported nothing with: $text"
	done
}

# expect_said TEXT... holds when bruter printed every TEXT during the last
# run: a notice to the operator, which is no result line.
expect_said() {
	local text
	_need_run
	for text in "$@"; do
		grep -Fq -- "$text" "$_console" || fail "bruter did not say: $text"
		_held "bruter said: $text"
	done
}

# expect_not_said TEXT... holds when bruter printed no TEXT during the last run.
expect_not_said() {
	local text
	_need_run
	for text in "$@"; do
		! grep -Fq -- "$text" "$_console" || fail "bruter said: $text"
		_held "bruter did not say: $text"
	done
}

# expect_same WHAT ACTUAL EXPECTED holds when the two are equal. It is for
# what a script reads from the service's side of a run, such as its log.
expect_same() {
	[[ "$2" == "$3" ]] || fail "$1: got '$2', expected '$3'"
	_held "$1: $3"
}

_need_run() {
	[[ -n "$_results" ]] || fail "nothing to check yet: call run_bruter first"
}

_held() {
	_assertions=$((_assertions + 1))
	echo "ok: ${*//$'\n'/, }" >&2
}

# _mismatch HEADLINE LINES prints a failed expectation next to what bruter
# reported, and ends the script.
_mismatch() {
	{
		echo "FAIL: $1"
		echo "    ${2//$'\n'/$'\n'    }"
		echo "bruter reported:"
		if [[ -s "$_results" ]]; then
			sed 's/^/    /' "$_results"
		else
			echo "    (nothing)"
		fi
	} >&2
	exit 1
}
