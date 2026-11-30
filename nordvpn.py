#!/usr/bin/env python3
"""Retrieve NordVPN HTTPS proxy URLs and WireGuard configurations through its API.

Use this module as a Python library or from the command line. Save credentials
with --login, then load them with NordVPN.from_config():

    from nordvpn import NordVPN

    vpn = NordVPN.from_config()       # Load credentials saved by --login.
    url = vpn.proxy()                 # Get a recommended proxy URL.
    vpn.proxy("JP", fresh=True)       # Select an unused proxy server in Japan.
    vpn.proxies(5)                    # Get five proxy URLs.
    print(vpn.wireguard("JP"))        # Print a WireGuard configuration for Japan.
    print(vpn.check_proxy(url))       # Check why a proxy refuses the login.

Proxy URLs include credentials, for example
https://user:pass@jp870.proxy.nordvpn.com:89. Each instance reuses servers for
the same country and connection type. Pass fresh=True to select servers that
the instance has not previously returned for that connection type. Server
recommendations are cached to reduce API requests.

To supply credentials directly, use NordVPN(username, password) for HTTPS
proxies or NordVPN(private_key=key) for WireGuard. The username and password
must be NordVPN service credentials.

Command line:
    python -m nordvpn --login        # Retrieve and save credentials using a token.
    python -m nordvpn                # Print an HTTPS proxy URL.
    python -m nordvpn -c JP -n 5     # Print five proxy URLs for Japan.
    python -m nordvpn -w -c JP       # Print a WireGuard configuration for Japan.
    python -m nordvpn -l             # List country codes and names.
    python -m nordvpn --check URL    # Check why a proxy refuses the login.

Author:
- David Pi
- Claude
- GitHub: https://github.com/libertypi/nordvpn
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import socket
import ssl
import sys
import time
import urllib.request
from dataclasses import dataclass
from getpass import getpass
from pathlib import Path
from threading import RLock
from urllib.parse import quote, unquote, urlencode, urlsplit

API = "https://api.nordvpn.com/v1"
CONFIG = Path(__file__).with_suffix(".json")  # nordvpn.json next to this file
PROXY_PORT = 89
WIREGUARD_PORT = 51820
_BATCH = 10  # fewest new servers per fetch; the surplus serves later fresh calls
_TTL = 3600  # seconds a fetched list may still supply new servers


class NordVPNError(Exception):
    pass


@dataclass(frozen=True)
class WireGuardConfig:
    """WireGuard configuration based on NordVPN's Linux client defaults.

    Convert to a string to generate a configuration in wg-quick format.
    """

    private_key: str
    public_key: str  # the server's
    hostname: str
    endpoint: str  # ip:port
    address: str = "10.5.0.2/16"
    dns: str = "103.86.96.100, 103.86.99.100"

    def __str__(self) -> str:
        return (
            f"[Interface]\nPrivateKey = {self.private_key}\n"
            f"Address = {self.address}\nDNS = {self.dns}\n\n"
            f"[Peer]\n# {self.hostname}\nPublicKey = {self.public_key}\n"
            f"AllowedIPs = 0.0.0.0/0,::/0\nEndpoint = {self.endpoint}\n"
            "PersistentKeepalive = 25\n"
        )


def _api(path: str, params: dict = None, token: str = None, timeout: float = 15):
    url = f"{API}{path}?{urlencode(params or {})}"
    headers = {}
    if token:
        auth = base64.b64encode(f"token:{token}".encode()).decode()
        headers["Authorization"] = f"Basic {auth}"
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers=headers), timeout=timeout
        ) as r:
            return json.load(r)
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise NordVPNError(f"NordVPN API {path}: {e}") from e


def fetch_credentials(token: str) -> dict:
    """Retrieve service credentials and a WireGuard private key using an access token.

    Return a dictionary with username, password, and private_key for NordVPN().
    """
    data = _api("/users/services/credentials", token=token)
    return {
        "username": data["username"],
        "password": data["password"],
        "private_key": data["nordlynx_private_key"],
    }


def save_credentials(credentials: dict, path: Path = None) -> None:
    """Save credentials as JSON, replacing any existing file at path.

    Default to nordvpn.json in this module's directory.
    """
    fd = os.open(path or CONFIG, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(fd, "w", encoding="utf-8") as f:
        json.dump(credentials, f, indent=2)


def _metadata(server: dict, technology: str, name: str) -> str | None:
    for t in server["technologies"]:
        if t["identifier"] == technology:
            for m in t["metadata"]:
                if m["name"] == name:
                    return m["value"]


class NordVPN:
    def __init__(
        self,
        username: str = None,
        password: str = None,
        *,
        private_key: str = None,
        timeout: float = 15,
    ):
        """Initialize a client with service credentials or a WireGuard private key.

        HTTPS proxies require the service username and password. WireGuard
        requires private_key. The network timeout is specified in seconds.
        """
        self.username = username
        self.password = password
        self.private_key = private_key
        self.timeout = timeout
        self._lock = RLock()
        self._countries = None  # code -> (id, name)
        self._lists = {}  # (technology, country) -> (fetch time, servers, list is complete)
        self._issued = {}  # (technology, country) -> servers, newest first

    @classmethod
    def from_config(cls, path: Path = None) -> NordVPN:
        """Create a client from credentials stored in a JSON file.

        Default to nordvpn.json in this module's directory.
        """
        path = path or CONFIG
        try:
            with open(path, encoding="utf-8") as f:
                return cls(**json.load(f))
        except (ValueError, TypeError) as e:
            raise NordVPNError(f"Bad credentials file {path}: {e}") from e

    def countries(self) -> dict[str, str]:
        """Return a mapping of country codes to country names."""
        with self._lock:
            if self._countries is None:
                self._countries = {
                    c["code"]: (c["id"], c["name"])
                    for c in _api("/servers/countries", timeout=self.timeout)
                }
            return {code: name for code, (_, name) in self._countries.items()}

    def proxy(self, country: str = None, *, fresh: bool = False) -> str:
        """Return an authenticated HTTPS proxy URL for the requested country.

        Reuse the most recently added proxy server for this country unless
        fresh=True requests one not previously returned by this instance.
        Omit country to select from all countries.
        """
        return self.proxies(1, country, fresh=fresh)[0]

    def proxies(
        self, count: int, country: str = None, *, fresh: bool = False
    ) -> list[str]:
        """Return count authenticated HTTPS proxy URLs for the requested country.

        Reuse proxy servers for this country, most recently added first,
        and select unused servers as needed. With fresh=True, select only
        proxy servers not previously returned by this instance.
        Omit country to select from all countries.
        """
        if not (self.username and self.password):
            raise NordVPNError("Proxies need the service username and password.")
        if count < 0:
            raise ValueError("count must not be negative")
        auth = f"{quote(self.username, safe='')}:{quote(self.password, safe='')}"
        hosts = (
            # The certificate is valid only for the proxy hostname.
            _metadata(s, "proxy_ssl", "proxy_hostname")
            or s["hostname"].replace(".nordvpn.com", ".proxy.nordvpn.com")
            for s in self._take("proxy_ssl", country, count, fresh)
        )
        return [f"https://{auth}@{host}:{PROXY_PORT}" for host in hosts]

    def wireguard(self, country: str = None, *, fresh: bool = False) -> WireGuardConfig:
        """Return a WireGuard configuration for the requested country.

        Reuse the most recently added WireGuard server for this country.
        With fresh=True, select a server not previously returned by this
        instance for WireGuard. Omit country to select from all countries.
        Convert the result to a string to generate a configuration in
        wg-quick format.
        """
        if not self.private_key:
            raise NordVPNError("WireGuard needs the private key.")
        (s,) = self._take("wireguard_udp", country, 1, fresh)
        return WireGuardConfig(
            private_key=self.private_key,
            public_key=_metadata(s, "wireguard_udp", "public_key"),
            hostname=s["hostname"],
            endpoint=f"{s['station']}:{WIREGUARD_PORT}",
        )

    def check_proxy(self, proxy: str) -> str:
        """Check HTTPS proxy authentication and return the result.

        Use credentials from the URL when present; otherwise, use this
        instance's credentials. Return "ok" for HTTP 200. For HTTP 407, return
        the proxy's session limit reason if provided, or "bad_credentials".
        Other responses return the HTTP status line.

        Session limit reasons include "session_limit_reached",
        "session_rate_limit_reached", and "session_connection_limit_reached".
        """
        u = urlsplit(proxy)
        if not u.hostname:
            raise NordVPNError(f"Not a proxy URL: {proxy}")
        if u.username:
            user, password = unquote(u.username), unquote(u.password or "")
        else:
            user, password = self.username, self.password
        auth = base64.b64encode(f"{user}:{password}".encode()).decode()
        with socket.create_connection(
            (u.hostname, u.port or PROXY_PORT), self.timeout
        ) as raw, ssl.create_default_context().wrap_socket(
            raw, server_hostname=u.hostname
        ) as s:
            s.sendall(
                "CONNECT api.nordvpn.com:443 HTTP/1.1\r\n"
                "Host: api.nordvpn.com:443\r\n"
                f"Proxy-Authorization: Basic {auth}\r\n\r\n".encode()
            )
            head = b""
            while b"\r\n\r\n" not in head and (chunk := s.recv(4096)):
                head += chunk
        status, *lines = head.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        code = status.split(" ")[1:2]
        if code == ["200"]:
            return "ok"
        if code == ["407"]:
            for line in lines:
                name, _, value = line.partition(":")
                if name.strip().lower() == "trailer" and "session_" in value:
                    return value.strip()
            return "bad_credentials"
        return status

    def _take(self, technology: str, country: str | None, count: int, fresh: bool):
        """Select servers for a technology and country, most recently added first.

        Reuse previously returned servers and add unused servers as needed.
        With fresh=True, select only unused servers.
        """
        country = country.upper() if country else None
        with self._lock:
            issued = self._issued.setdefault((technology, country), [])
            need = count if fresh else count - len(issued)
            if need > 0:
                issued[:0] = self._new(technology, country, need)
            return issued[:count]

    def _new(self, technology: str, country: str | None, count: int) -> list[dict]:
        """Return unused servers for a technology in API recommendation order.

        Exclude servers previously returned by this instance for the same
        technology, regardless of country.
        """
        seen = {
            s["hostname"]
            for (t, _), servers in self._issued.items()
            if t == technology
            for s in servers
        }

        def unseen(servers):
            return [s for s in servers if s["hostname"] not in seen]

        key = technology, country
        fetched, servers, complete = self._lists.get(key, (float("-inf"), (), False))
        new = unseen(servers)
        # Fetch when the list is old, or too short and not known to be complete.
        if time.monotonic() - fetched >= _TTL or (len(new) < count and not complete):
            limit = len(seen) + max(count, _BATCH)
            params = {
                "filters[servers_technologies][identifier]": technology,
                "fields[servers.hostname]": "",
                "fields[servers.station]": "",
                "fields[servers.technologies.identifier]": "",
                "fields[servers.technologies.metadata]": "",
                "limit": limit,
            }
            if country:
                self.countries()
                if country not in self._countries:
                    raise NordVPNError(f"Unknown country code: {country}")
                params["filters[country_id]"] = self._countries[country][0]
            servers = _api("/servers/recommendations", params, timeout=self.timeout)
            self._lists[key] = time.monotonic(), servers, len(servers) < limit
            new = unseen(servers)
        if len(new) < count:
            raise NordVPNError(
                f"{len(new)} unused {technology} servers in {country or 'any country'}, "
                f"{count} needed."
            )
        return new[:count]


def main() -> None:
    p = argparse.ArgumentParser(
        description="Retrieve NordVPN HTTPS proxy URLs and WireGuard configurations through NordVPN's API."
    )
    p.add_argument("-c", "--country", help="country code, e.g. JP")
    p.add_argument("-n", "--count", type=int, default=1, help="number of proxy URLs")
    p.add_argument("-w", "--wireguard", action="store_true", help="print a WireGuard config")
    p.add_argument("-l", "--list", action="store_true", help="list the countries")
    p.add_argument(
        "--login",
        nargs="?",
        const="",
        metavar="TOKEN",
        help="fetch the credentials with an access token and save them (asks when no TOKEN is given)",
    )
    p.add_argument("--check", metavar="URL", help="say why a proxy refuses the login (407)")
    p.add_argument("--config", type=Path, default=CONFIG, help="credentials file (default: %(default)s)")
    args = p.parse_args()
    if args.count < 1:
        p.error("--count must be at least 1")
    try:
        if args.login is not None:
            token = args.login or getpass("Access token: ")
            save_credentials(fetch_credentials(token), args.config)
            print(f"Saved {args.config}", file=sys.stderr)
        elif args.list:
            for code, name in sorted(NordVPN().countries().items()):
                print(f"{code} - {name}")
        else:
            vpn = NordVPN.from_config(args.config)
            if args.check:
                print(vpn.check_proxy(args.check))
            elif args.wireguard:
                print(vpn.wireguard(args.country), end="")
            else:
                print(*vpn.proxies(args.count, args.country), sep="\n")
    except FileNotFoundError:
        sys.exit(f"nordvpn: no credentials at {args.config}; run --login first.")
    except (NordVPNError, OSError) as e:
        sys.exit(f"nordvpn: {e}")


if __name__ == "__main__":
    main()
