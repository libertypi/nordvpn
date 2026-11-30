# nordvpn

Retrieve NordVPN HTTPS proxy URLs and WireGuard configurations through NordVPN's API.

Use the module as a Python library or from the command line. It consists of a single Python file with no external runtime dependencies. Save credentials to a local file for use in subsequent requests.

## Install

Requires Python 3.10 or later.

```sh
pip install git+https://github.com/libertypi/nordvpn.git
```

Alternatively, copy `nordvpn.py` into your script's directory.

## Log in

HTTPS proxies require NordVPN service credentials, and WireGuard requires a private key. To retrieve these credentials, create an access token in your Nord Account under NordVPN > manual setup, then run:

```sh
python -m nordvpn --login
```

The command prompts for the token and saves the credentials to `nordvpn.json` in the module's directory. Use `--config PATH` to specify a different credentials file when saving or loading credentials.

## Use from Python

```python
from nordvpn import NordVPN

vpn = NordVPN.from_config()       # Load credentials saved by --login.
url = vpn.proxy()                 # Get a recommended proxy URL.
vpn.proxy("JP", fresh=True)       # Select an unused proxy server in Japan.
vpn.proxies(5)                    # Get five proxy URLs.
print(vpn.wireguard("JP"))        # Print a WireGuard configuration for Japan.
print(vpn.check_proxy(url))       # Check why a proxy refuses the login.
```

Proxy URLs include credentials, for example `https://user:pass@jp870.proxy.nordvpn.com:89`. Use them with an HTTPS proxy client such as `requests` or `curl`.

Each `NordVPN` instance reuses servers for the same country and connection type. Pass `fresh=True` to select servers that the instance has not previously returned for that connection type. Server recommendations are cached, so selecting an unused server does not always require an API request. New servers follow NordVPN's recommendation order.

The module raises `NordVPNError` for API request failures, missing required credentials, unknown country codes, and insufficient unused servers. File and socket operations may raise `OSError`; a negative `count` passed to `proxies()` raises `ValueError`.

To supply credentials directly, use `NordVPN(username, password)` for HTTPS proxies or `NordVPN(private_key=key)` for WireGuard. The username and password must be NordVPN service credentials.

## Use from the command line

```sh
python -m nordvpn --login        # Retrieve and save credentials using an access token.
python -m nordvpn                # Print an HTTPS proxy URL.
python -m nordvpn -c JP -n 5     # Print five proxy URLs for Japan.
python -m nordvpn -w -c JP       # Print a WireGuard configuration for Japan.
python -m nordvpn -l             # List country codes and names.
python -m nordvpn --check URL    # Check why a proxy refuses the login.
```

## WireGuard configuration

`wireguard()` returns a `WireGuardConfig` object. Convert it to a string to generate a configuration in `wg-quick` format.

The tunnel defaults are based on [NordVPN's Linux client](https://github.com/NordSecurity/nordvpn-linux). The configuration includes both IPv4 and IPv6 default routes in `AllowedIPs`. Including the IPv6 route is intended to prevent IPv6 traffic from bypassing the VPN.

## Author

- David Pi
- Claude

## License

MIT
