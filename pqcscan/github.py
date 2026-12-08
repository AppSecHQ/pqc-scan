"""A small GitHub REST and GraphQL client on the standard library.

Callers are responsible for only placing validated values (see target.py) into request paths.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"


class GitHubError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"GitHub API {status}: {message}")
        self.status = status


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only within the API host, so the token is never sent anywhere else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(API).netloc:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GitHub:
    def __init__(self, token: str | None = None, timeout: int = 30):
        self.token = token if token is not None else os.environ.get("GITHUB_TOKEN", "")
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_SameHostRedirect())

    def request(self, method: str, path: str, body: object = None, params: dict | None = None) -> tuple[int, object]:
        url = API + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "pqc-scan",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                payload = json.loads(raw) if raw else None
            except ValueError:
                payload = None
            return exc.code, payload

    def _checked(self, method: str, path: str, body: object = None, params: dict | None = None) -> object:
        status, payload = self.request(method, path, body, params)
        if status >= 400:
            message = payload.get("message", "") if isinstance(payload, dict) else ""
            raise GitHubError(status, str(message)[:200])
        return payload

    def get(self, path: str, **params) -> object:
        return self._checked("GET", path, params=params or None)

    def try_get(self, path: str, **params) -> object | None:
        """GET that returns None for 404 (and other "not there" answers) instead of raising."""
        status, payload = self.request("GET", path, params=params or None)
        if status in (404, 409, 422, 451):
            return None
        if status >= 400:
            message = payload.get("message", "") if isinstance(payload, dict) else ""
            raise GitHubError(status, str(message)[:200])
        return payload

    def post(self, path: str, body: object) -> object:
        return self._checked("POST", path, body)

    def patch(self, path: str, body: object) -> object:
        return self._checked("PATCH", path, body)

    def delete(self, path: str) -> None:
        status, _ = self.request("DELETE", path)
        if status >= 400 and status != 404:
            raise GitHubError(status, "delete failed")

    def paginate(self, path: str, max_pages: int = 10, **params) -> list:
        items: list = []
        for page in range(1, max_pages + 1):
            batch = self.get(path, per_page=100, page=page, **params)
            if not isinstance(batch, list) or not batch:
                break
            items.extend(batch)
            if len(batch) < 100:
                break
        return items

    def graphql(self, query: str, variables: dict) -> dict:
        payload = self._checked("POST", "/graphql", {"query": query, "variables": variables})
        if not isinstance(payload, dict) or payload.get("errors"):
            raise GitHubError(200, "GraphQL query failed")
        return payload.get("data") or {}
