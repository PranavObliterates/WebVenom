from types import SimpleNamespace

import pytest

from scripts import passive_check


class Client:
    def __init__(self, status=200):
        self.status = status
        self.seen = []

    def get(self, path):
        self.seen.append(path)
        if self.status is None:
            raise OSError
        return SimpleNamespace(status_code=self.status, content=b"fixture")


ROUTES = [SimpleNamespace(path="/a", methods=["GET"])]


@pytest.mark.parametrize("status", [None, 302, 404, 500])
def test_failures_never_count_as_negatives(status):
    client = Client(status)
    with pytest.raises(RuntimeError):
        passive_check.verify_baselines(client, ROUTES, ["/a"])
    assert client.seen == ["/a"]


@pytest.mark.parametrize("paths", [[], ["/a", "/a"], ["/b"]])
def test_inventory_refused_before_requests(paths):
    client = Client()
    with pytest.raises(RuntimeError):
        passive_check.verify_baselines(client, ROUTES, paths)
    assert not client.seen


@pytest.mark.parametrize("requests", [[], ["/a", "/a"], ["/a?extra"], ["/other"]])
def test_missing_or_unexpected_requests(monkeypatch, requests):
    def exercise(client, routes, *, active):
        assert active is False
        for path in requests:
            try:
                client.get(path)
            except RuntimeError:
                pass
        return []

    monkeypatch.setattr(passive_check, "_run_client_checks", exercise)
    client = Client()
    with pytest.raises(RuntimeError):
        passive_check.verify_baselines(client, ROUTES, ["/a"])
    assert client.seen == (["/a"] if requests == ["/a", "/a"] else [])
