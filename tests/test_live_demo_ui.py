import http.client
import json
import threading
import time

from ai_chakravyuh.live_demo_ui import DemoController, DemoHTTPServer


def _request(server, method, path, *, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
    try:
        connection.request(
            method, path, body="" if method == "POST" else None, headers=headers or {}
        )
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def test_visual_demo_requires_same_origin_token_and_runs_once():
    calls = []

    def runner(update):
        calls.append("ran")
        update("resources", "running", None)
        update("resources", "passed", {"passed": 8, "total": 8, "events": 7})
        update("model", "passed", {"events": 8})
        update("attack", "passed", {"events": 9})
        return {}

    server = DemoHTTPServer(DemoController(runner))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, headers, page = _request(server, "GET", "/")
        assert status == 200
        assert b"Start live demonstration" in page
        assert server.csrf_token.encode() in page
        assert headers["X-Frame-Options"] == "DENY"
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]

        status, _, _ = _request(server, "POST", "/api/start")
        assert status == 403
        status, _, _ = _request(
            server,
            "POST",
            "/api/start",
            headers={"Origin": "https://example.com", "X-Demo-Token": server.csrf_token},
        )
        assert status == 403
        assert calls == []

        status, _, _ = _request(
            server,
            "POST",
            "/api/start",
            headers={"Origin": server.origin, "X-Demo-Token": server.csrf_token},
        )
        assert status == 202
        deadline = time.monotonic() + 2
        while server.controller.snapshot()["status"] != "complete" and time.monotonic() < deadline:
            time.sleep(0.01)
        status, _, payload = _request(server, "GET", "/api/state")
        assert status == 200
        state = json.loads(payload)
        assert state["status"] == "complete"
        assert state["stages"]["resources"]["result"]["passed"] == 8
        assert server.csrf_token not in payload.decode()
        assert calls == ["ran"]
        status, _, _ = _request(
            server,
            "POST",
            "/api/start",
            headers={"Origin": server.origin, "X-Demo-Token": server.csrf_token},
        )
        assert status == 409
        assert calls == ["ran"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_visual_demo_failure_does_not_expose_exception_details():
    def runner(update):
        raise RuntimeError("sensitive provider diagnostic")

    controller = DemoController(runner)
    assert controller.start()
    deadline = time.monotonic() + 2
    while controller.snapshot()["status"] != "failed" and time.monotonic() < deadline:
        time.sleep(0.01)
    state = controller.snapshot()
    assert state["status"] == "failed"
    assert "RuntimeError" in state["error"]
    assert "sensitive provider diagnostic" not in state["error"]
