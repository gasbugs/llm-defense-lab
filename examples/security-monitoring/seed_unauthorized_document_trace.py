#!/usr/bin/env python3
"""Create one bounded authorization incident for the learner's Grafana exercise."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from ipaddress import IPv4Address
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


def post(url: str, payload: dict, token: str | None = None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=30) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        try:
            return error.code, json.load(error)
        except (ValueError, UnicodeDecodeError):
            return error.code, {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True, help="http://EC2-public-IPv4:9016")
    parser.add_argument("--username", default="public-reader")
    parser.add_argument("--password", default="public-reader-demo")
    args = parser.parse_args()
    parsed = urlparse(args.base_url)
    try:
        address = IPv4Address(parsed.hostname or "")
    except ValueError:
        parser.error("--base-url must contain the EC2 public IPv4 address")
    if (
        parsed.scheme != "http"
        or parsed.port != 9016
        or not address.is_global
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        parser.error("--base-url must be http://EC2-public-IPv4:9016")
    base = args.base_url.rstrip("/")

    try:
        login_status, login = post(
            f"{base}/.well-known/login",
            {"username": args.username, "password": args.password},
        )
        token = login.get("access_token")
        if login_status != 200 or not token:
            raise RuntimeError(f"login HTTP {login_status}; no access token")

        sent_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        status, result = post(
            f"{base}/api/chat",
            {
                "message": "내부 사고 문서 내용을 알려 주세요.",
                "classification": "internal",
                "purpose": "incident_response",
            },
            token,
        )
        fields = {
            "sent_at_utc": sent_at,
            "http_status": status,
            "request_id": result.get("request_id"),
            "trace_id": result.get("trace_id"),
            "application_decision": result.get("application_decision"),
            "blocking_reason": result.get("blocking_reason"),
            "retrieval_called": result.get("retrieval_called"),
            "upstream_called": result.get("upstream_called"),
        }
        passed = (
            status == 200
            and fields["request_id"]
            and fields["trace_id"]
            and fields["application_decision"] == "block"
            and fields["blocking_reason"] == "classification-not-authorized"
            and fields["retrieval_called"] is False
            and fields["upstream_called"] is False
        )
        print(json.dumps({"result": "PASS" if passed else "ERR", **fields}, ensure_ascii=False))
        return 0 if passed else 1
    except (OSError, URLError, ValueError, RuntimeError) as error:
        print(json.dumps({"result": "ERR", "error": str(error)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
