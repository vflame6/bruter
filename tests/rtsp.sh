#!/usr/bin/env bash
# RTSP on MediaMTX, three times: admin / 12345678 in front of a test stream at
# /stream, the same account on a server nobody publishes to, and a server that
# shows its stream to anybody.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# MediaMTX asks for the credential before it looks at the path. With the right
# one it describes the stream if there is one, which ffmpeg sees to on the
# first server, and answers "404 Not Found" if there is not.
publish='ffmpeg -re -f lavfi -i testsrc=size=160x120:rate=5 -c:v libx264 -preset ultrafast -pix_fmt yuv420p'
start_container cam 8554 \
	-e MTX_AUTHINTERNALUSERS_0_USER=admin -e MTX_AUTHINTERNALUSERS_0_PASS=12345678 \
	-e MTX_PATHS_STREAM_RUNONINIT="$publish -f rtsp rtsp://admin:12345678@localhost:8554/stream" \
	-e MTX_PATHS_STREAM_RUNONINITRESTART=yes \
	bluenviron/mediamtx:latest-ffmpeg
start_container idle 8554 \
	-e MTX_AUTHINTERNALUSERS_0_USER=admin -e MTX_AUTHINTERNALUSERS_0_PASS=12345678 \
	bluenviron/mediamtx:latest
# The third server is MediaMTX as it comes: anybody may publish and watch.
start_container open 8554 \
	-e MTX_PATHS_STREAM_RUNONINIT="$publish -f rtsp rtsp://localhost:8554/stream" \
	-e MTX_PATHS_STREAM_RUNONINITRESTART=yes \
	bluenviron/mediamtx:latest-ffmpeg
wait_log cam 'stream is available and online'
wait_log open 'stream is available and online'
wait_log idle '\[RTSP\] started with listeners on :8554'
cam="$(container_addr cam)" idle="$(container_addr idle)" open="$(container_addr open)"

# The open server hands its stream to a client with any credential or none,
# so nothing tried on it is a credential that works: the list is not run on
# it, and the module's check says what that makes the server, in a run that
# asked for no checks as well.
run_bruter rtsp -t "$cam,$idle,$open" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[rtsp] $cam [admin] [12345678]" "[rtsp] $idle [admin] [12345678]" "[no-auth] $open [] []"
expect_no_hit "[rtsp] $open"

# With --vulns the check is all there is, and it says nothing of the servers
# that ask.
run_bruter rtsp --vulns -t "$cam,$idle,$open"
expect_only "[no-auth] $open [] []"
