#!/usr/bin/env bash
# Bootstrap of pridem on a clean Ubuntu 24.04 x86_64 box (TZ section 6.1).
#
# Six actions, no questions: check the host; install the packages; clone pridem
# at the pinned commit; build the venv without an index; link `current` and
# `pridem`; register the box and run its agent when the Panel gave a token. In
# the repository this file is a template: the release workflow
# substitutes the five pins below -- tag, commit, the wheel's sha256 and the two
# sources, the repository and the wheel's address -- and publishes the result as
# an asset of the GitHub Release, next to the pridem wheel; tier 3 substitutes a
# local clone and a file:// wheel built in its run. With unsubstituted pins it
# refuses.
#
# PRIDEM_ROOT prefixes every path the script reads or writes (empty on a box);
# it changes where, never what.
#
# Every fetch over the network is tried again: one 504 of a server outside must
# not fail an install (DM-80). curl by its own retries, git clone by a loop,
# apt by Acquire::Retries; the sha256 of every download is checked after it.
#
# First contact with the Panel (DM-143): the Panel shows one command --
#   curl -fsSLO <install.sh> && PRIDEM_REGISTER_TOKEN=<t> PRIDEM_PANEL=<api> bash install.sh
# The token comes in the environment alone: this script never reads it into a
# variable, never prints it, never passes it as an argument -- `pridem
# register` and ask_pass take it from the environment they inherit. With the token the box
# registers -- before it has a passport (DM-241): the Panel issued the token
# for the server whose passport it holds, gets the box's age key with the
# registration and puts `install` in the box's queue once the passport is
# encrypted for it -- and its agent becomes a service; a box registered before
# is connected anew (DM-242). Without the token a box registered already keeps
# its registration and has its service made sure of; else the machine is all
# there is, said why.
#
# The machine's repository may be closed (DM-420). It is read with no pass
# first; when GitHub refuses it, the Panel is asked for one by the same token
# -- which this does not spend: POST <PRIDEM_PANEL>/connect/code-token, the
# token in the header X-Primer-Token -- and the clone and the wheel go by the
# pass, an hour's token to read that repository alone. The pass is a variable
# of this script: in the environment of git and curl while they run, never an
# argument, never a file, never a line of the log. The pins and the sums are
# held the same on both ways.
#
# The screen gets this script's own lines, 1/6 ... 6/6, and nothing else: what
# apt, git, curl and pip print goes to the install's log,
# /var/log/pridem-install.log (0600, written anew on every run; /opt/pridem may
# not be there yet). A refusal says why, then the log's last lines and its path
# (DM-112). fd 3 and 4 are the screen's stdout and stderr.
set -euo pipefail
set -E # the ERR trap below in functions too
exec 3>&1 4>&2

TAG="@PRIDEM_TAG@"
COMMIT="@PRIDEM_COMMIT@"
WHEEL_SHA256="@PRIDEM_WHEEL_SHA256@"
REPO="@PRIDEM_REPO@"
WHEEL_URL="@PRIDEM_WHEEL_URL@"
SOPS_VERSION="v3.13.3"
SOPS_SHA256="e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b"

ROOT="${PRIDEM_ROOT:-}"
HOME_DIR="$ROOT/opt/pridem"
TARGET="$HOME_DIR/versions/$TAG"
BIN="$ROOT/usr/local/bin"

LOG="" # the install's log, once it is open
PASS="" # the pass to a closed REPO, once the Panel gave it

say() { # a line of this script: the screen, and the log once it is open
    printf '%s\n' "$*" >&3
    if [[ -n ${LOG:-} ]]; then
        printf '%s\n' "$*"
    fi
}

# a refusal: before the log opens stderr is the screen; after, fd 4 is
fail() {
    if [[ -z ${LOG:-} ]]; then
        echo "install.sh: $*" >&2
        exit 1
    fi
    echo "install.sh: $*"
    {
        echo "install.sh: $*"
        echo "--- the last lines of $LOG ---"
        tail -n 20 "$LOG"
        echo "Full log: $LOG"
    } >&4
    exit 1
}

# a command that failed outside a condition -- apt, pip, a checksum: the same
# refusal, with the log's tail (set -E: in functions too)
trap 'fail "a command failed (exit $?, line $LINENO)"' ERR

# curl with its retries: 5 more tries, on any error, 2 s apart
curl_get=(curl -fsSL --retry 5 --retry-all-errors --retry-delay 2)

fetch() { # <url> <file>; with the pass a file of the release comes by the API
    if [[ -n ${PASS:-} && $1 == "$REPO/releases/download/$TAG/"* ]]; then
        local asset
        api "releases/tags/$TAG" application/vnd.github+json "$work/release.json"
        asset=$(asset_of "${1##*/}" "$work/release.json") ||
            fail "the release $TAG of $REPO has no ${1##*/}"
        api "releases/assets/$asset" application/octet-stream "$2"
        return 0
    fi
    "${curl_get[@]}" -o "$2" "$1" || fail "cannot download $1"
}

api() { # <path> <accept> <file>: GitHub's API of the repository by the pass;
    # curl makes the header itself out of its environment and leaves it behind
    # when it is sent to another host, where the files are
    PRIDEM_CODE_PASS="$PASS" "${curl_get[@]}" --variable %PRIDEM_CODE_PASS \
        --expand-header "Authorization: Bearer {{PRIDEM_CODE_PASS}}" \
        -H "Accept: $2" -o "$3" \
        "https://api.github.com/repos/${REPO#https://github.com/}/$1" ||
        fail "cannot download $1 of $REPO by the pass"
}

asset_of() { # <name> <the API's answer of a release>: the id of its file
    python3 -c '
import json, sys

name, answer = sys.argv[1:]
with open(answer, encoding="utf-8") as file:
    assets = json.load(file)["assets"]
print(next(int(asset["id"]) for asset in assets if asset["name"] == name))
' "$1" "$2"
}

by_pass() { # <command>: with the pass in its environment, for git's credential
    # helper, and no git configuration of the box (none is no file), whose helper
    # would keep it
    # shellcheck disable=SC2016 # the helper names the variable, never its value
    PRIDEM_CODE_PASS="$PASS" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$work/none" \
        GIT_CONFIG_COUNT=1 \
        GIT_CONFIG_KEY_0="credential.https://github.com.helper" \
        GIT_CONFIG_VALUE_0='!f() { test "$1" = get && printf "username=x-access-token\npassword=%s\n" "$PRIDEM_CODE_PASS"; }; f' \
        "$@"
}

closed() { # <repository>: GitHub refuses it with no pass
    [[ $1 == https://* ]] || return 1
    local said
    said=$(GIT_TERMINAL_PROMPT=0 git ls-remote "$1" HEAD 2>&1) && return 1
    [[ $said =~ (could not read Username|Authentication failed|error: 40[13]|not found) ]]
}

ask_pass() { # PASS -- the Panel's, by the registration token of the environment
    [[ -n ${PRIDEM_REGISTER_TOKEN:-} && -n ${PRIDEM_PANEL:-} ]] ||
        fail "$REPO is closed: a pass to it is given for PRIDEM_REGISTER_TOKEN by PRIDEM_PANEL -- use the command of the Panel"
    PASS=$(python3 -c '
import http.client, json, os, sys, time
from urllib.parse import urlsplit


def no(said):
    print(said)
    sys.exit(1)


repo, at = sys.argv[1], urlsplit(os.environ["PRIDEM_PANEL"])
here = at.scheme == "http" and at.hostname in ("127.0.0.1", "::1", "localhost")
if not at.hostname or not (here or at.scheme == "https"):
    no("PRIDEM_PANEL is not https://<host>")
kind = http.client.HTTPConnection if here else http.client.HTTPSConnection
head = {"X-Primer-Token": os.environ["PRIDEM_REGISTER_TOKEN"]}
for attempt in range(3):
    if attempt:
        time.sleep(2)
    try:
        link = kind(at.netloc, timeout=60)
        link.request("POST", "/connect/code-token", headers=head)
        answer = link.getresponse()
        status, body = answer.status, answer.read(65536)
    except (OSError, http.client.HTTPException) as error:
        said = f"it does not answer ({type(error).__name__})"
        continue
    try:
        found = json.loads(body)
    except ValueError:
        found = None
    found = found if isinstance(found, dict) else {}
    if status < 500 or "code" in found:
        break
    said = f"it answers {status}"
else:
    no(said)
token, code = found.get("token"), found.get("code")
if status == 200:
    good = isinstance(token, str) and token.isascii() and token.isprintable()
    if not good or " " in token or str(found.get("repo")).lower() != repo.lower():
        no("its answer is no pass to it")
    print(token)
elif isinstance(code, str) and code.startswith("token-"):
    no(f"{code} -- take a new command in the Panel")
elif isinstance(code, str):
    no(code)
elif status in (404, 405):
    no("it gives no passes yet -- update the Panel first")
else:
    no(f"it answers {status}")
' "${REPO#https://github.com/}") ||
        fail "$REPO is closed and the Panel $PRIDEM_PANEL gave no pass to it: $PASS"
    echo "$REPO is closed: the Panel gave a pass to it"
}

apt_update() { # the update of apt; a failed one is tried once more, 30 s later:
    # a source of the host that refused once (FIX 21.12: 403 of a mirror on
    # the runner) refuses no install; a second failure stops it as before
    if ! DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a \
        apt-get -o DPkg::Lock::Timeout=600 -o Acquire::Retries=5 update; then
        echo "the update of apt failed: once more in 30 s"
        sleep 30
        DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a \
            apt-get -o DPkg::Lock::Timeout=600 -o Acquire::Retries=5 update
    fi
}

clone() { # <tag> <repository> <directory>: 5 tries, 2 s apart
    local try
    for try in 1 2 3 4 5; do
        if GIT_TERMINAL_PROMPT=0 ${PASS:+by_pass} git clone --quiet --depth 1 --branch "$1" "$2" "$3"; then
            return 0
        fi
        rm -rf "$3"
        echo "install.sh: git clone of $2 failed (try $try of 5)" >&2
        if [[ -z ${PASS:-} ]] && closed "$2"; then
            ask_pass
        fi
        [[ $try == 5 ]] || sleep 2
    done
    fail "cannot clone $2 at $1"
}

# 1. The host: exactly Ubuntu 24.04 on x86_64, as root, with real pins.
[[ $TAG =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && $COMMIT =~ ^[0-9a-f]{40}$ &&
    $WHEEL_SHA256 =~ ^[0-9a-f]{64}$ &&
    $REPO =~ ^(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|file:///[^[:space:]]+)$ &&
    $WHEEL_URL =~ ^(https://github\.com/|file:///)[^[:space:]]+\.whl$ ]] ||
    fail "pins are not set: use install.sh from the GitHub Release of a tag"
[[ -r $ROOT/etc/os-release ]] || fail "no /etc/os-release: not Ubuntu 24.04"
os_id="" os_version=""
while IFS='=' read -r key value; do
    case $key in
        ID) os_id=${value//\"/} ;;
        VERSION_ID) os_version=${value//\"/} ;;
    esac
done <"$ROOT/etc/os-release"
[[ $os_id == "ubuntu" && $os_version == "24.04" ]] ||
    fail "needs Ubuntu 24.04, found '${os_id} ${os_version}'"
arch=$(uname -m)
[[ $arch == "x86_64" ]] || fail "needs x86_64, found ${arch}"
[[ $(id -u) == "0" ]] || fail "needs root"

# The log, once the host is known and the user is root: everything printed from
# here on is its, but for say and fail.
mkdir -p "$ROOT/var/log"
(umask 077 && : >"$ROOT/var/log/pridem-install.log")
exec >>"$ROOT/var/log/pridem-install.log" 2>&1
LOG="$ROOT/var/log/pridem-install.log"
say "1/6 host: Ubuntu 24.04 x86_64, root"

if [[ -x $TARGET/venv/bin/pridem && $("$TARGET/venv/bin/pridem" version) == "pridem ${TAG#v}" ]]; then
    say "2-4/6 pridem $TAG is installed already"
else
    # 2. Packages: apt waits for the dpkg lock instead of breaking it and asks
    #    nothing (no debconf dialog, needrestart restarts by itself) -- the two
    #    variables are for the apt calls alone; sops is not in apt on 24.04 and
    #    comes from its release by version and sha256.
    apt_update
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a \
        apt-get -o DPkg::Lock::Timeout=600 -o Acquire::Retries=5 \
        install -y python3 python3-venv git curl age
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    fetch "https://github.com/getsops/sops/releases/download/$SOPS_VERSION/sops-$SOPS_VERSION.linux.amd64" \
        "$work/sops"
    echo "$SOPS_SHA256  $work/sops" | sha256sum -c --strict
    install -m 0755 "$work/sops" "$BIN/sops"
    say "2/6 packages: python3 python3-venv git curl age sops $SOPS_VERSION"

    # 3. The pinned clone: the tag must be the commit the release was built from.
    clone "$TAG" "$REPO.git" "$work/pridem"
    head=$(git -C "$work/pridem" rev-parse HEAD)
    [[ $head == "$COMMIT" ]] || fail "tag $TAG is $head, the pin is $COMMIT"
    say "3/6 clone: $TAG at $COMMIT"

    # 4. The venv without an index: the runtime from wheels/ by the lock, the
    #    wheel of pridem from the Release; nothing is built here. A venv cannot
    #    be moved, so an earlier attempt that did not end installed is removed.
    fetch "$WHEEL_URL" "$work/pridem-${TAG#v}-py3-none-any.whl"
    echo "$WHEEL_SHA256  $work/pridem-${TAG#v}-py3-none-any.whl" | sha256sum -c --strict
    rm -rf "$TARGET"
    # the machine's home is root's alone, like every file of the box
    install -d -m 0700 "$HOME_DIR"
    mkdir -p "$HOME_DIR/versions"
    python3 -m venv "$TARGET/venv"
    "$TARGET/venv/bin/pip" install --no-index --find-links "$work/pridem/wheels" \
        --require-hashes -r "$work/pridem/requirements.lock"
    "$TARGET/venv/bin/pip" install --no-index --no-deps \
        "$work/pridem-${TAG#v}-py3-none-any.whl"
    version=$("$TARGET/venv/bin/pridem" version)
    [[ $version == "pridem ${TAG#v}" ]] || fail "installed pridem says '$version'"
    say "4/6 venv: $TARGET/venv, $version"
fi

# 5. The links: `current` to this version, `pridem` on the PATH.
ln -sfn "$TARGET" "$HOME_DIR/current"
ln -sfn "$HOME_DIR/current/venv/bin/pridem" "$BIN/pridem"
say "5/6 links: $HOME_DIR/current -> $TARGET, $BIN/pridem"

# 6. The agent (DM-143): with a token -- register, then the service: the
#    Panel installs the product by a command (DM-241); a box registered
#    before -- of any form -- is connected anew (register --reconnect,
#    DM-242: refused while a product is on it). Without a token: registered
#    already -- its service made sure of; else the machine alone, said why.
#    The token stays in the environment.
if [[ -n ${PRIDEM_REGISTER_TOKEN:-} ]]; then
    register=(register)
    again=""
    if [[ -e $HOME_DIR/agent/registration.json || -L $HOME_DIR/agent/registration.json ]]; then
        register+=(--reconnect)
        again=" anew"
    fi
    if [[ -n ${PRIDEM_PANEL:-} ]]; then
        register+=(--panel "$PRIDEM_PANEL")
    fi
    "$BIN/pridem" "${register[@]}" || fail "the box is not registered$again: see above"
    "$BIN/pridem" agent install || fail "the agent's service did not start: see above"
    say "6/6 agent: registered$again; its service runs -- the Panel installs the product"
elif [[ -f $HOME_DIR/agent/registration.json ]]; then
    "$BIN/pridem" agent install || fail "the agent's service did not start: see above"
    say "6/6 agent: registered already; its service runs"
else
    say "6/6 agent: not registered -- no PRIDEM_REGISTER_TOKEN; the machine works without the Panel"
fi
