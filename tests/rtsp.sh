#!/usr/bin/env bash
# RTSP on MediaMTX, twice: admin / 12345678 in front of a test stream at
# /stream, and the same account on a server nobody publishes to.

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
wait_log cam 'stream is available and online'
wait_log idle '\[RTSP\] started with listeners on :8554'
cam="$(container_addr cam)" idle="$(container_addr idle)"

run_bruter rtsp -t "$cam,$idle" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[rtsp] $cam [admin] [12345678]" "[rtsp] $idle [admin] [12345678]"
