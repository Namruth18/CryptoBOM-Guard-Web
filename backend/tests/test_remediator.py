import json

import requests
import pytest

from remediator import create_gitlab_mr


def test_gitlab_mr_creates_branch_commit_and_merge_request(monkeypatch):
    calls = []
    responses = [
        {"default_branch": "main"},
        {"name": "branch"},
        {"id": 123},
        {"web_url": "https://gitlab.com/group/service/-/merge_requests/8", "iid": 8},
    ]

    def fake_request(method, url, headers, timeout, **kwargs):
        calls.append((method, url, headers, kwargs))
        response = requests.Response()
        response.status_code = 201 if method == "POST" else 200
        response.headers["content-type"] = "application/json"
        response._content = json.dumps(responses[len(calls) - 1]).encode()
        return response

    monkeypatch.setattr(requests, "request", fake_request)
    pr = {
        "branch": "cryptobom/test",
        "title": "Crypto update",
        "body": "Review findings",
        "files": [{"path": "pqc-tls/config.conf", "content": "tls"}],
    }

    result = create_gitlab_mr("group/service", "secret-token", pr)

    assert result["url"].endswith("/merge_requests/8")
    assert result["base"] == "main"
    assert calls[0][1].endswith("/projects/group%2Fservice")
    assert all(call[2]["PRIVATE-TOKEN"] == "secret-token" for call in calls)
    assert calls[2][3]["json"]["actions"][0]["content"] == "tls"
    assert calls[3][3]["json"]["source_branch"] == "cryptobom/test"


def test_gitlab_project_path_is_validated_before_request():
    with pytest.raises(ValueError, match="project"):
        create_gitlab_mr("https://evil.invalid/group/repo", "token", {})
