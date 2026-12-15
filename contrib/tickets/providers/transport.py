"""Host-bound HTTPS for opt-in self-managed issue destinations."""

import json
from http.client import HTTPException
import os
from pathlib import Path
import re
import stat
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

MAX_RESPONSE = 4 * 1024 * 1024
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST = re.compile(rf"(?:{LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?")


class DeliveryError(Exception):
    """A fixed diagnostic suitable for a private runner log."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def approved_token(host, provider):
    directory = os.environ.get(f"PATCH_RACCOON_{provider.upper()}_TOKEN_DIR")
    if not directory or not Path(directory).is_absolute() or not hasattr(os, "O_NOFOLLOW"):
        raise DeliveryError("Configure an absolute directory with an owner-private, host-specific token file.")
    path = Path(directory) / (host + ".token")
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            mode = os.fstat(stream.fileno())
            if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
                raise OSError
            # Read one byte beyond the longest accepted token plus its optional newline.
            value = stream.read(4098).removesuffix(b"\n")
    except OSError:
        raise DeliveryError("Could not read the approved owner-private, host-specific token file.") from None
    if not re.fullmatch(rb"[A-Za-z0-9._~+/-]{1,4096}={0,2}", value) or len(value) > 4096:
        raise DeliveryError("Use a single provider token in the approved host-specific file.")
    return value.decode("ascii")


def https(host, path, method, payload=None, *, provider=None, status=False):
    """Read/write only the selected origin, never a Location URL or a configured proxy."""
    if not isinstance(host, str) or len(host) > 253 or not HOST.fullmatch(host):
        raise DeliveryError("Use an explicit lowercase DNS host over HTTPS.")
    headers = {"Accept": "application/json"}
    if provider is not None:
        token = approved_token(host, provider)
        if provider == "jira":
            headers["Authorization"] = "Bearer " + token
        else:
            headers["PRIVATE-TOKEN"] = token
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, allow_nan=False).encode("utf-8")
    request = Request(f"https://{host}/{path}", data=data, headers=headers, method=method)
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=20) as response:
            if status:
                return response.status
            raw = response.read(MAX_RESPONSE + 1)
            if not 200 <= response.status < 300 or len(raw) > MAX_RESPONSE:
                raise DeliveryError("Unexpected provider status or oversized issue response.")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise DeliveryError("Unrecognized provider response.")
            return result
    except HTTPError as exc:
        exc.close()
        if status:
            return exc.code
        raise DeliveryError("Issue request failed. Check host, credentials, provider response and redirect settings.") from None
    except (OSError, HTTPException, ValueError, RecursionError):
        raise DeliveryError("Issue request failed. Check host, credentials and provider response.") from None
