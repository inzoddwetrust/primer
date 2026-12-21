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
# register` takes it from the environment it inherits. With the token the box
# registers -- before it has a passport (DM-241): the Panel issued the token
# for the server whose passport it holds, gets the box's age key with the
# registration and puts `install` in the box's queue once the passport is
# encrypted for it -- and its agent becomes a service; a box registered before
# is connected anew (DM-242). Without the token a box registered already keeps
# its registration and has its service made sure of; else the machine is all
# there is, said why.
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

fetch() { # <url> <file>
    "${curl_get[@]}" -o "$2" "$1" || fail "cannot download $1"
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
        if git clone --quiet --depth 1 --branch "$1" "$2" "$3"; then
            return 0
        fi
        rm -rf "$3"
        echo "install.sh: git clone of $2 failed (try $try of 5)" >&2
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
