"""A GitHub whose repositories are closed, and a Panel that gives passes to
them (DM-420) -- both on the loopback, for a git that is the real one.

``ClosedGithub`` answers for ``https://github.com`` with ``git http-backend``:
the machine's git is told nothing of a test but where the network is -- a proxy
of the loopback (``https_proxy``) that opens ``CONNECT github.com:443`` to this
server, and the certificate it trusts (``GIT_SSL_CAINFO``): ``networked``. A
repository opens to the pass of its own name alone, given as GitHub takes it:
the user ``x-access-token``, the pass as the password. ``ends`` -- the pass
that opened the refs is refused at the pack, as one whose hour is over;
``holds`` -- the pack is not answered until ``go``; ``away`` -- no connection.
``releases`` -- the files of a repository's releases: by their address of
``github.com`` when it is open, by ``api.github.com`` with a pass in a header
when it is not; both answer with a redirect to a third host, which refuses a
request that brought the pass along.

``ConnectPanel`` is the Panel's side of ``POST /connect/code-token``, a server
of the loopback for a box that has no key yet: the registration token in a
header, not spent by it.

``CodePanel`` is the Panel's side of ``POST /agent/v1/code-token``: the
signature checked by the box's public half, a new pass for every answer. Told
to, it answers a refusal, a status, nothing.
"""

import base64
import binascii
import json
import os
import re
import secrets
import ssl
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import NameOID

from pridem.identity import (
    Registration,
    load_seed,
    mint_key,
    public_key,
    write_registration,
)
from pridem.protocol import CodeToken, CodeTokenRequest, signed_headers, signing_string
from pridem.runner import CommandFailed, Stream, SubprocessRunner
from pridem.steps.identity import Answer, Cause, PanelUnreachable

PANEL = "https://panel.example.org"
FILES = "release-assets.githubusercontent.com"
NAMES = ("github.com", "api.github.com", FILES)
USER = "x-access-token"


def _certificate(directory: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "github.com")])
    now = datetime.now(UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in NAMES]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert, private = directory / "github.pem", directory / "github.key"
    cert.write_bytes(made.public_bytes(Encoding.PEM))
    private.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    return cert, private


class ClosedGithub:
    """``https://github.com`` with ``repos/<owner>/<name>.git`` in it."""

    def __init__(self, directory: Path, address: tuple[str, int] | None = None) -> None:
        """``address`` -- tier 3: the server itself on ``<ip>:443``, the names
        of GitHub sent there by ``/etc/hosts``, no proxy."""
        self.repos = directory / "github"
        self.repos.mkdir(parents=True)
        self.cert, private = _certificate(directory)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(self.cert, private)
        self.open: dict[str, str] = {}
        """A pass that opens -> its repository, lower case."""
        self.public: set[str] = set()
        """Repositories anybody reads."""
        self.asked: list[tuple[str, str, bool]] = []
        """Every request: its repository, the pass, whether it opened."""
        self.releases: dict[tuple[str, str], dict[str, bytes]] = {}
        """``(<repository>, <tag>)`` -> the files of the release."""
        self.led: list[str] = []
        """What came to the host of the files with a pass."""
        self.ends = 0
        """How many packs more find the pass over."""
        self.away = False
        self.holds = threading.Event()
        self.held = threading.Event()
        self.go = threading.Event()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_CONNECT(self) -> None:
                if outer.away or self.path not in {f"{name}:443" for name in NAMES}:
                    self.send_error(502)
                    self.close_connection = True
                    return
                self.send_response(200)
                self.end_headers()
                self.connection = outer.tls.wrap_socket(
                    self.connection, server_side=True
                )
                self.rfile = self.connection.makefile("rb")
                self.wfile = self.connection.makefile("wb", 0)
                self.close_connection = False

            def _body(self) -> bytes:
                if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
                    return self.rfile.read(int(self.headers.get("Content-Length", 0)))
                body = b""
                while size := int(self.rfile.readline(), 16):
                    body += self.rfile.read(size)
                    self.rfile.readline()
                self.rfile.readline()
                return body

            def _answer(self) -> None:
                body = self._body()
                status, headers, data = outer.answer(
                    self.command, self.path, dict(self.headers.items()), body
                )
                self.send_response(status)
                for key, value in headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _answer

        self.server = ThreadingHTTPServer(address or ("127.0.0.1", 0), Handler)
        if address is not None:
            self.server.socket = self.tls.wrap_socket(
                self.server.socket, server_side=True, do_handshake_on_connect=False
            )
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def proxy(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def give(self, repo: str) -> str:
        """A new pass to ``repo``, as the App of the Panel makes one."""
        token = f"ghs_{secrets.token_urlsafe(30)}"
        self.open[token] = repo.lower()
        return token

    def _opens(self, repo: str, authorization: str, *, pack: bool) -> bool:
        if repo in self.public:
            return True
        user = token = ""
        if authorization.startswith("Bearer "):
            user, token = USER, authorization[7:]
        if authorization.startswith("Basic "):
            try:
                text = base64.b64decode(authorization[6:]).decode()
            except (binascii.Error, UnicodeDecodeError):
                text = ""
            user, _, token = text.partition(":")
        opens = user == USER and self.open.get(token) == repo
        if opens and pack and self.ends:
            self.ends -= 1
            del self.open[token]
            opens = False
        self.asked.append((repo, token, opens))
        return opens

    def answer(
        self, method: str, path: str, headers: Mapping[str, str], body: bytes
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        where, _, query = path.partition("?")
        host = headers.get("Host", "")
        if host != "github.com" or "/releases/download/" in where:
            return self._file(host, where, headers)
        found = re.match(r"^/([^/]+/[^/]+?)\.git/", where)
        repo = found[1].lower() if found else ""
        pack = method == "POST" and b"command=ls-refs" not in body
        if not self._opens(repo, headers.get("Authorization", ""), pack=pack):
            return 401, [("WWW-Authenticate", 'Basic realm="GitHub"')], b""
        if pack and self.holds.is_set():
            self.held.set()
            self.go.wait(60)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_PROJECT_ROOT": str(self.repos),
            "GIT_HTTP_EXPORT_ALL": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "PATH_INFO": f"/{repo}.git{where[len(repo) + 5 :]}",  # any case is one
            "QUERY_STRING": query,
            "REQUEST_METHOD": method,
            "CONTENT_TYPE": headers.get("Content-Type", ""),
            "CONTENT_LENGTH": str(len(body)),
            "HTTP_CONTENT_ENCODING": headers.get("Content-Encoding", ""),
            "GIT_PROTOCOL": headers.get("Git-Protocol", ""),
        }
        return _backend(env, body, self.repos.parent)

    def _file(
        self, host: str, where: str, headers: Mapping[str, str]
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        """A file of a release, or the API's answer of one."""
        authorization = headers.get("Authorization", "")
        files = [
            (repo, tag, name, data)
            for (repo, tag), found in self.releases.items()
            for name, data in found.items()
        ]
        if host == FILES:
            if authorization:
                self.led.append(authorization)
                return 400, [], b""
            return 200, [], files[int(where.removeprefix("/"))][3]
        if host == "github.com":
            for number, (repo, tag, name, _) in enumerate(files):
                asked = f"/{repo}/releases/download/{tag}/{name}"
                if where.lower() == asked.lower() and repo.lower() in self.public:
                    return 302, [("Location", f"https://{FILES}/{number}")], b""
            return 404, [], b""
        found = re.match(r"^/repos/([^/]+/[^/]+)/releases/(tags|assets)/(.+)$", where)
        assert found is not None, where
        repo, kind, what = found[1].lower(), found[2], found[3]
        if not self._opens(repo, authorization, pack=False):
            return (401 if authorization else 404), [], b"{}"
        mine = [
            (number, tag, name)
            for number, (whose, tag, name, _) in enumerate(files)
            if whose.lower() == repo
        ]
        if kind == "tags":
            assets = [{"id": n, "name": name} for n, tag, name in mine if tag == what]
            if not assets:
                return 404, [], b"{}"
            return 200, [], json.dumps({"tag_name": what, "assets": assets}).encode()
        assert headers.get("Accept") == "application/octet-stream"
        if int(what) not in [number for number, _, _ in mine]:
            return 404, [], b"{}"
        return 302, [("Location", f"https://{FILES}/{what}")], b""


def _backend(
    env: Mapping[str, str], body: bytes, directory: Path
) -> tuple[int, list[tuple[str, str]], bytes]:
    """``git http-backend``, a CGI: its input and its output through files --
    the runner of the machine reads lines, and a pack is none."""
    mark = secrets.token_hex(8)
    given, made = directory / f"{mark}.in", directory / f"{mark}.out"
    given.write_bytes(body)
    script = 'exec git http-backend <"$1" >"$2"'
    SubprocessRunner().run(
        ["sh", "-c", script, "sh", str(given), str(made)],
        env=env,
        expect=(0, 1),
        timeout=60,
        on_line=lambda stream, line, cut: None,
    )
    head, _, data = made.read_bytes().partition(b"\r\n\r\n")
    given.unlink()
    made.unlink()
    status, headers = 200, []
    for line in head.decode().split("\r\n"):
        key, _, value = line.partition(": ")
        if key == "Status":
            status = int(value.split()[0])
        else:
            headers.append((key, value))
    return status, headers, data


def outside(github: ClosedGithub) -> dict[str, str]:
    """Where the network is, for git and curl alike."""
    return {
        "https_proxy": github.proxy,
        "GIT_SSL_CAINFO": str(github.cert),
        "CURL_CA_BUNDLE": str(github.cert),
    }


def networked(
    env: Callable[[Path], dict[str, str]], github: ClosedGithub
) -> Callable[[Path], dict[str, str]]:
    """``git_env`` of the machine with where the network is."""

    def made(root: Path) -> dict[str, str]:
        return {
            **env(root),
            "https_proxy": github.proxy,
            "GIT_SSL_CAINFO": str(github.cert),
        }

    return made


class CodePanel:
    """The Panel of ``PANEL`` (see the module)."""

    def __init__(self, github: ClosedGithub, public: str, origin: str = PANEL) -> None:
        self.origin = origin
        self.github = github
        self.public = Ed25519PublicKey.from_public_bytes(base64.b64decode(public))
        self.lasts = timedelta(hours=1)
        self.asked: list[str] = []
        self.given: list[str] = []
        self.says: list[tuple[int, bytes] | Cause] = []
        """What the next requests are answered instead of a pass."""
        self.always: tuple[int, bytes] | Cause | None = None
        self.foreign: set[str] = set()
        """Repositories not of the server's project."""

    def request(
        self,
        method: str,
        url: str,
        body: bytes,
        headers: Mapping[str, str],
        timeout: float | None,
    ) -> Answer:
        assert (method, url) == ("POST", f"{self.origin}/agent/v1/code-token")
        signed = signed_headers(headers)
        message = signing_string("POST", urlsplit(url).path, signed.time, body)
        self.public.verify(base64.b64decode(signed.signature), message.encode())
        repo = CodeTokenRequest.model_validate_json(body).repo
        self.asked.append(repo)
        said = self.says.pop(0) if self.says else self.always
        if repo.lower() in self.foreign:
            said = refusal("code-repo-foreign")
        if isinstance(said, str):
            raise PanelUnreachable(said)
        if said is not None:
            return Answer(*said)
        token = self.github.give(repo)
        self.given.append(token)
        ends = (datetime.now(UTC) + self.lasts).strftime("%Y-%m-%dT%H:%M:%SZ")
        made = CodeToken.model_validate(
            {"repo": repo, "token": token, "expires_at": ends}
        )
        return Answer(200, made.model_dump_json().encode())


class ConnectPanel:
    """The Panel of a first contact (see the module); ``token`` -- the
    registration token it gave, ``repo`` -- the machine's repository."""

    def __init__(self, github: ClosedGithub, token: str, repo: str) -> None:
        self.asked: list[tuple[str, str, bytes]] = []
        """Every request: its path, its token, its body."""
        self.given: list[str] = []
        self.always: tuple[int, bytes] | None = None
        """What it answers instead of a pass."""
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                given = self.headers.get("X-Primer-Token", "")
                outer.asked.append((self.path, given, body))
                if outer.always is not None:
                    status, answer = outer.always
                elif given != token:
                    status, answer = refusal("token-unknown")
                else:
                    ends = datetime.now(UTC) + timedelta(hours=1)
                    made = {
                        "repo": repo,
                        "token": github.give(repo),
                        "expires_at": ends.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                    outer.given.append(made["token"])
                    status, answer = 200, json.dumps(made).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"


def refusal(code: str, status: int = 403) -> tuple[int, bytes]:
    return status, json.dumps({"code": code}).encode()


def register_box(home: Path, panel: str = PANEL) -> str:
    """The box of ``home`` (``/opt/pridem``) with its key and registered in
    ``panel``; the public half of the key."""
    home.mkdir(parents=True, exist_ok=True)
    mint_key(home)
    write_registration(
        home,
        Registration(
            box_id="box-1",
            server_name="tier-one",
            # a Panel over http is a loopback's: its base is its own (agent_base)
            agent_url=f"{panel if panel.startswith('https:') else PANEL}/agent/v1/",
            heartbeat_s=30,
            full_state_s=300,
            poll_s=60,
            panel=panel,
            registered_at="2026-12-25T10:00:00Z",
        ),
    )
    return public_key(load_seed(home, os.geteuid()))


class ProcessArguments:
    """Every argument of every process of the box, read while a run goes."""

    def __init__(self) -> None:
        self.seen: set[str] = set()
        self._over = threading.Event()

    def _read(self) -> None:
        while not self._over.wait(0.02):
            for path in Path("/proc").glob("[0-9]*/cmdline"):
                try:
                    self.seen.add(path.read_bytes().replace(b"\0", b" ").decode())
                except (OSError, UnicodeDecodeError):
                    continue

    @contextmanager
    def watched(self) -> Iterator[None]:
        thread = threading.Thread(target=self._read, daemon=True)
        thread.start()
        try:
            yield
        finally:
            self._over.set()
            thread.join()


SEARCHES = 5
GONE = ": No such file or directory"


def holders_of(value: str, *roots: Path) -> list[str]:
    """The files under ``roots`` with ``value`` in them, by ``grep -rlF``.

    The box lives while it is searched: a service of the system takes its
    directory out of ``/tmp`` and grep, which had it listed, ends with 2. When
    that is all it says -- every line of stderr is ``GONE`` -- the whole search
    is made anew, ``SEARCHES`` times at most; any other error is raised at
    once. What a search found is kept whatever its code: it is returned with
    the last one's, or named in the note of the error."""
    found: list[str] = []
    for left in reversed(range(SEARCHES)):
        errors: list[str] = []

        def keep(
            stream: Stream, line: str, cut: bool, errors: list[str] = errors
        ) -> None:
            if stream is Stream.STDERR:
                errors.append(line)
            elif line not in found:
                found.append(line)

        try:
            SubprocessRunner().run(
                ["grep", "-rlF", "--", value, *(str(root) for root in roots)],
                expect=(0, 1),
                timeout=120,
                on_line=keep,
            )
            break
        except CommandFailed as failed:
            gone = bool(errors) and all(line.endswith(GONE) for line in errors)
            if left and failed.code == 2 and gone:
                continue
            failed.add_note(f"found before it failed: {found}")
            raise
    return found
