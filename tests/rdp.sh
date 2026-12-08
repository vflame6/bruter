#!/usr/bin/env bash
# RDP with Network Level Authentication, against FreeRDP's shadow server.
# The only account is alice / Autumn2026!; the run should report that pair and
# nothing for the other password.

set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
container_name="bruter-rdp-test-$$"
container_image="bruter-rdp-test:$$"
work_dir="$(mktemp -d)"

cleanup() {
	docker rm -f "$container_name" >/dev/null 2>&1 || true
	docker image rm -f "$container_image" >/dev/null 2>&1 || true
	rm -rf "$work_dir"
}
trap cleanup EXIT

docker build -q -t "$container_image" -f - "$work_dir" <<'DOCKERFILE'
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
	&& apt-get install -y --no-install-recommends freerdp2-shadow-x11 xvfb winpr-utils \
	&& rm -rf /var/lib/apt/lists/* \
	&& mkdir -p /etc/winpr \
	&& winpr-hash -u alice -p 'Autumn2026!' -f sam > /etc/winpr/SAM
CMD ["sh", "-c", "Xvfb :1 -screen 0 1024x768x24 >/dev/null 2>&1 & sleep 1; DISPLAY=:1 exec freerdp-shadow-cli /port:3389 /sec:nla /sam-file:/etc/winpr/SAM"]
DOCKERFILE

docker run -d --name "$container_name" -p 127.0.0.1::3389 "$container_image" >/dev/null

port="$(docker port "$container_name" 3389/tcp | awk -F: 'NR == 1 { print $NF }')"
if [[ -z "$port" ]]; then
	echo "could not determine the container RDP port" >&2
	exit 1
fi

ready=false
for _ in {1..30}; do
	if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
		ready=true
		break
	fi
	sleep 1
done
if [[ "$ready" != true ]]; then
	echo "the RDP container did not become ready" >&2
	docker logs "$container_name" >&2 || true
	exit 1
fi

printf 'Winter2026!\nAutumn2026!\n' > "$work_dir/passwords.txt"

cd "$root_dir"
go run . rdp -t "127.0.0.1:$port" -u alice -p "$work_dir/passwords.txt" -c 1
