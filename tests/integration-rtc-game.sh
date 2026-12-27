#!/usr/bin/env bash
# integration-rtc-game.sh - a multiplayer game through a real LiveKit server
#
# Copyright (C) 2026 Zach Podbielniak
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Synapse, LiveKit and lk-jwt-service in rootless podman on 127.0.0.1, an
# encrypted room, and examples/game-positions as the players.  None of them
# has a sound device.
#
#   1. two play, then four: everybody hears everybody, and nothing sent on
#      the reliable channel is missing or repeated;
#   2. a fifth member of the room joins the session without keys.  The
#      server sends it every packet, and it can read none; the players
#      refuse what it sends in clear;
#   3. the host leaves: the others are told, agree on the next one, get new
#      keys, and play on without a gap;
#   4. the server goes away for a moment: they all come back.
#
# GAME_SABOTAGE=no-keys gives nobody keys and GAME_SABOTAGE=keys gives them
# to the outsider: both must FAIL in step 2.
#
# Alice and bob hold a call in the same room all along (a tone, no device):
# neither the call nor the game sees anything of the other.

if [ -z "${BASH_VERSION:-}" ] || shopt -oq posix
then
	exec bash "${0}" "$@"
fi

set -euo pipefail

NAME='integration-rtc-game'
LIVEKIT='docker.io/livekit/livekit-server:v1.13.11'
SYNAPSE='ghcr.io/element-hq/synapse:v1.167.0'
JWT_SERVICE='ghcr.io/element-hq/lk-jwt-service:0.11.0'

case "${1:-}" in
	-h|--help)
		echo "Usage: MATRIX_TEST_INTEGRATION=1 ${NAME}.sh"
		echo ''
		echo 'Plays a game through real servers in rootless podman, in about a minute.'
		echo ''
		echo 'Examples:'
		echo '  make test-integration'
		echo "  MATRIX_TEST_INTEGRATION=1 GAME_SABOTAGE=keys bash tests/${NAME}.sh"
		echo "  MATRIX_TEST_INTEGRATION=1 GAME_KEEP=1 bash tests/${NAME}.sh"
		exit 0
		;;
	--license)
		echo 'AGPL-3.0-or-later'
		exit 0
		;;
esac

skip () {
	echo "${NAME}: skipped (${1})"
	exit 0
}

[[ "${MATRIX_TEST_INTEGRATION:-0}" == '1' ]] || skip 'set MATRIX_TEST_INTEGRATION=1'
ROOT="$(CDPATH='' cd -- "$(dirname -- "${0}")/.." && pwd)"
BUILD="${MATRIX_BUILD_DIR:-build/release}"
[[ "${BUILD}" == /* ]] || BUILD="${ROOT}/${BUILD}"
PLAYER="${BUILD}/examples/game-positions"
SABOTAGE="${GAME_SABOTAGE:-}"
STARTED="${SECONDS}"

for tool in podman curl yq openssl ss timeout
do
	command -v "${tool}" >/dev/null 2>&1 || skip "${tool} is not installed"
done
[[ -x "${PLAYER}" ]] || skip "no ${PLAYER}: make examples"
timeout 30 podman info >/dev/null 2>&1 || skip 'rootless podman does not answer'
for image in "${LIVEKIT}" "${SYNAPSE}" "${JWT_SERVICE}"
do
	podman image exists "${image}" && continue
	echo "${NAME}: pulling ${image}"
	timeout 300 podman pull -q "${image}" >/dev/null 2>&1 || skip "cannot pull ${image}"
done

# ── The run's own directory, containers and processes ─────────────────

RUN="$(mktemp -d "${TMPDIR:-/tmp}/matrix-game-XXXXXX")"
chmod 700 "${RUN}"
TAG="matrix-game-${RUN##*-}-$$"
CONTAINERS=()
declare -A PIDS=()

cleanup () {
	local rc=$?
	local pid

	trap '' INT TERM HUP
	for pid in "${PIDS[@]}"
	do
		kill "${pid}" 2>/dev/null || true
	done
	for pid in "${PIDS[@]}"
	do
		timeout 5 tail --pid="${pid}" -f /dev/null 2>/dev/null || kill -KILL "${pid}" 2>/dev/null || true
		wait "${pid}" 2>/dev/null || true
	done
	if [[ -n "${GAME_KEEP:-}" ]]
	then
		for pid in "${CONTAINERS[@]}"
		do
			timeout 10 podman logs "${pid}" > "${RUN}/${pid##*-}.log" 2>&1 || true
		done
	fi
	if [[ "${#CONTAINERS[@]}" -gt 0 ]]
	then
		timeout 60 podman rm -f -v -t 0 "${CONTAINERS[@]}" >/dev/null 2>&1 || true
	fi
	if [[ -n "${GAME_KEEP:-}" ]]
	then
		echo "${NAME}: left in ${RUN}"
	else
		rm -rf "${RUN}"
	fi
	exit "${rc}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail () {
	local log
	local container

	echo "${NAME}: FAILED: ${1} (after $(( SECONDS - STARTED ))s)"
	for log in "${RUN}"/*.out "${RUN}"/*.err
	do
		[[ -s "${log}" ]] || continue
		echo "---- ${log##*/} ----"
		tail -n 25 "${log}"
	done
	for container in "${CONTAINERS[@]}"
	do
		echo "---- ${container} ----"
		timeout 10 podman logs --tail 12 "${container}" 2>&1 || true
	done
	exit 1
}

say () {
	echo "${NAME}: ${1} ($(( SECONDS - STARTED ))s)"
}

secret () {
	head -c "${1}" /dev/urandom | od -An -tx1 | tr -d ' \n'
}

# wait_for <seconds> <what went wrong> <command>...
wait_for () {
	local until_s=$(( SECONDS + ${1} ))
	local what="${2}"

	shift 2
	until "$@" >/dev/null 2>&1
	do
		(( SECONDS < until_s )) || fail "${what}"
		sleep 0.2
	done
}

PORT=0
pick_port () {
	while :
	do
		PORT=$(( 20000 + $(od -An -N2 -tu2 /dev/urandom) % 12000 ))
		[[ -z "$(ss -Hltnu "sport = :${PORT}")" ]] && return
	done
}

pick_port; FED_PORT="${PORT}"
pick_port; HS_PORT="${PORT}"
pick_port; LK_PORT="${PORT}"
pick_port; LK_TCP="${PORT}"
pick_port; LK_UDP="${PORT}"
pick_port; JWT_PORT="${PORT}"
HS="http://127.0.0.1:${HS_PORT}"
SERVER_NAME="localhost:${FED_PORT}"
LK_SECRET="$(secret 24)"

run () {
	local name="${TAG}-${1}"

	shift
	CONTAINERS+=( "${name}" )
	podman run -d --name "${name}" --network host --label org.matrix-glib.test=game "$@" >/dev/null ||
		fail "podman run ${name}"
}

# ── The servers ───────────────────────────────────────────────────────

mkdir "${RUN}/servers" "${RUN}/data"
cat > "${RUN}/servers/livekit.yaml" <<YAML
port: ${LK_PORT}
bind_addresses: ["127.0.0.1"]
rtc:
  tcp_port: ${LK_TCP}
  udp_port: ${LK_UDP}
  use_external_ip: false
  node_ip: 127.0.0.1
  enable_loopback_candidate: true
  interfaces:
    includes: [lo]
keys:
  lk-jwt-service: ${LK_SECRET}
room:
  auto_create: false
logging:
  level: debug
YAML
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "${RUN}/servers/key.pem" \
	-out "${RUN}/servers/cert.pem" -days 2 -subj /CN=localhost -addext 'subjectAltName=DNS:localhost' 2>/dev/null ||
	fail 'making a certificate'
cat > "${RUN}/servers/lk-jwt-service.yaml" <<YAML
id: lk-jwt-service
url: null
as_token: $(secret 32)
hs_token: $(secret 32)
sender_localpart: _lk_jwt_service
namespaces:
  users: [{exclusive: false, regex: ".*"}]
io.element.msc4502.scopes: ["urn:matrix:client:io.element.msc4502:rooms:is_joined"]
io.element.msc4512.proxy_prefix: rtc/livekit
io.element.msc4512.proxy_url: "http://127.0.0.1:${JWT_PORT}"
YAML
cat > "${RUN}/servers/homeserver.yaml" <<YAML
server_name: "${SERVER_NAME}"
public_baseurl: "${HS}/"
pid_file: /data/homeserver.pid
signing_key_path: /data/signing.key
report_stats: false
macaroon_secret_key: "$(secret 24)"
form_secret: "$(secret 24)"
tls_certificate_path: /servers/cert.pem
tls_private_key_path: /servers/key.pem
listeners:
  - port: ${FED_PORT}
    bind_addresses: ["127.0.0.1"]
    type: http
    tls: true
    resources: [{names: [client, federation]}]
  - port: ${HS_PORT}
    bind_addresses: ["127.0.0.1"]
    type: http
    tls: false
    resources: [{names: [client, federation]}]
database:
  name: sqlite3
  args: {database: /data/homeserver.db}
media_store_path: /data/media
trusted_key_servers: []
enable_registration: true
enable_registration_without_verification: true
rc_registration: {per_second: 100, burst_count: 100}
rc_login:
  address: {per_second: 100, burst_count: 100}
  account: {per_second: 100, burst_count: 100}
rc_message: {per_second: 100, burst_count: 200}
app_service_config_files: [/servers/lk-jwt-service.yaml]
max_event_delay_duration: 24h
experimental_features:
  msc4143_enabled: true
  msc4502_enabled: true
  msc4512_enabled: true
matrix_rtc:
  advertise_msc4195_stable: true
  transports:
    - type: livekit
      livekit_service_url: "http://127.0.0.1:${JWT_PORT}"
YAML
chmod 755 "${RUN}/servers"
chmod 644 "${RUN}/servers/"*
run livekit -v "${RUN}/servers/livekit.yaml:/livekit.yaml:ro,z" "${LIVEKIT}" --config /livekit.yaml
run homeserver -v "${RUN}/data:/data:z" -v "${RUN}/servers:/servers:ro,z" --user 0:0 --entrypoint /bin/sh \
	"${SYNAPSE}" -c 'python -m synapse.app.homeserver -c /servers/homeserver.yaml --generate-keys && exec python -m synapse.app.homeserver -c /servers/homeserver.yaml'
run jwt -e "LIVEKIT_URL=ws://127.0.0.1:${LK_PORT}" -e LIVEKIT_KEY=lk-jwt-service -e "LIVEKIT_SECRET=${LK_SECRET}" \
	-e "LIVEKIT_JWT_BIND=127.0.0.1:${JWT_PORT}" -e LIVEKIT_INSECURE_SKIP_VERIFY_TLS=YES_I_KNOW_WHAT_I_AM_DOING \
	-e "LIVEKIT_HS_SERVER_NAME=${SERVER_NAME}" -e "LIVEKIT_CS_API_URL_OVERRIDES=${SERVER_NAME}=${HS}" \
	-e LIVEKIT_AS_REGISTRATION_FILE=/servers/lk-jwt-service.yaml -v "${RUN}/servers:/servers:ro,z" "${JWT_SERVICE}"
wait_for 60 'the homeserver did not answer' curl -sf -m 2 "${HS}/_matrix/client/versions"
wait_for 60 'lk-jwt-service did not answer' curl -sf -m 2 "http://127.0.0.1:${JWT_PORT}/healthz"
wait_for 60 'LiveKit did not answer' curl -sf -m 2 "http://127.0.0.1:${LK_PORT}/"
say 'the servers answer'

# ── The accounts and the room ─────────────────────────────────────────

# as <user> <method> <path> [body]
as () {
	curl -sf -m 15 -X "${2}" ${4:+-d "${4}"} \
		-H @<(printf 'Authorization: Bearer %s' "$(< "${RUN}/${1}.token")") "${HS}/_matrix/client/v3/${3}"
}

ALL=( alice bob carol dave eve )
for who in "${ALL[@]}"
do
	( umask 077
	curl -sf -m 15 -X POST -d "{\"username\":\"${who}\",\"password\":\"$(secret 18)\",\"auth\":{\"type\":\"m.login.dummy\"}}" \
		"${HS}/_matrix/client/v3/register" | yq -p json -r '.access_token' > "${RUN}/${who}.token" ) ||
		fail "registering ${who}"
done
# As Element makes rooms: whoever may talk may be in a call, or a game.
ROOM="$(as alice POST createRoom '{"preset":"public_chat",
	"initial_state":[{"type":"m.room.encryption","state_key":"","content":{"algorithm":"m.megolm.v1.aes-sha2"}}],
	"power_level_content_override":{"events":{"org.matrix.msc3401.call.member":0}}}' | yq -p json -r '.room_id')" ||
	fail 'making the room'
for who in "${ALL[@]:1}"
do
	as "${who}" POST "join/$(yq -n -r "\"${ROOM}\" | @uri")" '{}' >/dev/null || fail "${who} joining the room"
done

# ── Playing ───────────────────────────────────────────────────────────

start () {
	local who="${1}"
	local how=( --any-device )

	shift
	[[ "${SABOTAGE}" == 'no-keys' ]] && how=( --no-encryption )
	[[ "${who}" == 'eve' && "${SABOTAGE}" != 'keys' ]] && how=( --no-encryption )
	"${PLAYER}" --homeserver "${HS}" --token-file "${RUN}/${who}.token" --room "${ROOM}" "${how[@]}" "$@" \
		> "${RUN}/${who}.out" 2> "${RUN}/${who}.err" &
	PIDS["${who}"]=$!
}

# stop <who>: it leaves, and prints its results.
stop () {
	kill -TERM "${PIDS[${1}]}"
	timeout 20 tail --pid="${PIDS[${1}]}" -f /dev/null || fail "${1} does not leave"
	wait "${PIDS[${1}]}" || fail "${1} failed"
	unset "PIDS[${1}]"
}

said () {
	grep -q -- "${2}" "${RUN}/${1}.out"
}

mxid () {
	echo "@${1}:${SERVER_NAME}"
}

# all_reach <who>...: each of them reaches each of the others.
all_reach () {
	local a
	local b

	for a in "$@"
	do
		for b in "$@"
		do
			[[ "${a}" == "${b}" ]] || wait_for 30 "${a} does not reach ${b}" said "${a}" "^PEER $(mxid "${b}") "
		done
	done
}

# value <who> <of whom> <key>: from the results.
value () {
	sed -n "s/^PLAYER $(mxid "${2}") .*\\b${3}=\\([0-9.]*\\).*/\\1/p" "${RUN}/${1}.out"
}

total () {
	sed -n "s/^TOTALS .*\\b${2}=\\([0-9]*\\).*/\\1/p" "${RUN}/${1}.out"
}

start alice --with-call
wait_for 30 'alice did not join' said alice '^JOINED '
start bob --with-call
all_reach alice bob
for who in alice bob
do
	wait_for 30 "${who} is not in a call beside the game" said "${who}" '^CALL 2 hears$'
done
say 'two play, and hold a call'
start carol
start dave
all_reach alice bob carol dave
say 'four play'
for who in bob carol dave
do
	[[ "$(grep -o '^JOINED .*' "${RUN}/${who}.out")" == "$(grep -o '^JOINED .*' "${RUN}/alice.out")" ]] ||
		fail "${who} is in another session"
	said "${who}" "^HOST $(mxid alice)\$" || fail "${who} has another host than alice"
done

grep -h '^CALL [3-9]' "${RUN}/"{alice,bob}.out && fail 'a player is seen in the call'
start eve
wait_for 30 'eve did not join' said eve '^JOINED '
sleep 4
stop eve
(( $(total eve received) == 0 )) || fail 'somebody without keys could read'
(( $(total eve rejected) > 200 )) || fail "eve was sent only $(total eve rejected) packets: that shows nothing"
said alice "^PEER $(mxid eve) " && fail 'alice listens to somebody who sends in clear'
say "somebody without keys was sent $(total eve rejected) packets and read none"

stop alice
(( $(total alice rejected) > 0 )) || fail 'alice never refused what eve sent in clear'
for who in bob carol dave
do
	wait_for 20 "${who} was not told that alice left" said "${who}" "^LEFT $(mxid alice)\$"
	wait_for 20 "${who} did not get bob or carol or dave as the host" said "${who}" '^HOST .*'
done
[[ "$(tail -qn 1 <(grep '^HOST' "${RUN}/bob.out"))" == "$(tail -qn 1 <(grep '^HOST' "${RUN}/carol.out"))" &&
	"$(tail -qn 1 <(grep '^HOST' "${RUN}/bob.out"))" == "$(tail -qn 1 <(grep '^HOST' "${RUN}/dave.out"))" ]] ||
	fail 'they have different hosts'
[[ "$(tail -qn 1 <(grep '^HOST' "${RUN}/bob.out"))" == "HOST $(mxid alice)" ]] && fail 'alice is still the host'
say "the host left: $(tail -qn 1 <(grep '^HOST' "${RUN}/bob.out"))"
sleep 5
grep -q '^GAP' "${RUN}/"{bob,carol,dave}.out && fail 'a reliable message was lost or repeated'

podman restart -t 0 "${TAG}-livekit" >/dev/null || fail 'restarting LiveKit'
for who in bob carol dave
do
	wait_for 45 "${who} did not come back" said "${who}" '^RECONNECTED'
done
say 'the server came back, and so did they'
before="$(grep -c '^AT ' "${RUN}/bob.out" || true)"
moves () {
	(( $(grep -c '^AT ' "${RUN}/bob.out") > before + 2 ))
}
wait_for 30 'nobody moves' moves
stop carol
stop dave
stop bob
for who in bob carol dave
do
	for other in bob carol dave
	do
		[[ "${who}" == "${other}" ]] && continue
		(( $(value "${who}" "${other}" lossy) > 600 )) || fail "${who} hardly heard ${other}"
	done
done
grep -h '^PLAYER' "${RUN}/"{bob,carol,dave}.out
grep -h '^TOTALS' "${RUN}/"{bob,carol,dave}.out
echo "${NAME}: ok ($(( SECONDS - STARTED ))s)"
