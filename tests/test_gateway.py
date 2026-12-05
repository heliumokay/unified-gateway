"""Start the public launchers against independent loopback model servers."""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
ANSWER = "The test service is available."


class Model(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, status, obj, content_type="application/json"):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        model = self.server.model
        slots = 1 if self.server.role == "outbound" else 2
        routes = {
            "/health": {"status": "ok"},
            "/healthz": {"status": "ok"},
            "/v1/models": {"data": [{"id": "unused"}, {"id": model}]},
            "/props": {"total_slots": slots, "model_path": model, "chat_template": "fixture",
                       "default_generation_settings": {"n_ctx": 262144}},
            "/slots": [{"id": i, "n_ctx": 262144, "is_processing": False} for i in range(slots)],
        }
        self.respond(200 if self.path in routes else 404, routes.get(self.path, {}))

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/apply-template":
            return self.respond(200, {"prompt": "test message"})
        if self.path == "/tokenize":
            return self.respond(200, {"tokens": [1, 2, 3]})
        if self.path != "/v1/chat/completions":
            return self.respond(404, {})
        self.server.chat_models.append(body.get("model"))
        if body.get("model") != self.server.model:
            return self.respond(400, {"error": {"message": "unexpected model"}})
        if self.server.role != "primary":
            return self.respond(400, {"error": {"message": "unexpected generation for simple chat"}})
        text = ANSWER
        common = {"id": "chat-test", "model": self.server.model, "created": 1}
        if body.get("stream"):
            frames = []
            for delta, finish in [({"role": "assistant", "content": text}, None), ({}, "stop")]:
                chunk = {**common, "object": "chat.completion.chunk",
                         "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
                frames.append("data: " + json.dumps(chunk) + "\n\n")
            frames.append("data: [DONE]\n\n")
            return self.respond(200, "".join(frames).encode(), "text/event-stream")
        self.respond(200, {**common, "object": "chat.completion",
                           "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                        "finish_reason": "stop"}]})


@contextmanager
def backend(role):
    with ThreadingHTTPServer(("127.0.0.1", 0), Model) as server:
        server.role = role
        server.model = role + "-test-model"
        server.chat_models = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


def request(port, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}" + path, data=data,
                                 headers={"Content-Type": "application/json"})
    with HTTP.open(req, timeout=20) as resp:
        return json.load(resp)


@contextmanager
def service(launcher, env, port, log_path):
    with log_path.open("wb") as log:
        proc = subprocess.Popen([sys.executable, "-B", str(ROOT / "bin" / launcher)],
                                env=env, stdout=log, stderr=log, start_new_session=True)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    request(port, "/health")
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError(f"{launcher} failed to start:\n{log_path.read_text()[-4000:]}")
            yield
        finally:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)


class GatewayTest(unittest.TestCase):
    def test_configured_servers_and_client_response(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            site = Path(tmp) / "site"
            env = {"PATH": os.environ["PATH"], "HOME": tmp, "LANG": "C.UTF-8",
                   "PYTHONDONTWRITEBYTECODE": "1", "UNIFIED_GATEWAY_CONFIG_DIR": str(site)}
            models = {role: stack.enter_context(backend(role))
                      for role in ("inbound", "primary", "outbound")}
            # Reserve both ephemeral ports together to obtain distinct addresses.
            with socket.socket() as a, socket.socket() as b:
                a.bind(("127.0.0.1", 0))
                b.bind(("127.0.0.1", 0))
                public_port, control_port = a.getsockname()[1], b.getsockname()[1]

            def run(name, *args, check=True):
                return subprocess.run([sys.executable, "-B", str(ROOT / "bin" / name), *args],
                                      env=env, check=check, capture_output=True, text=True, timeout=30)

            run("init-site")
            key = site / "credentials/context-contract.key"
            original_key = key.read_bytes()
            self.assertNotEqual(run("init-site", check=False).returncode, 0)
            self.assertEqual(key.read_bytes(), original_key)
            settings = {"GATEWAY_LISTEN_ADDR": "127.0.0.1", "GATEWAY_LISTEN_PORT": public_port,
                        "GATEWAY_PRIMARY_CONTROL_PORT": control_port, "GATEWAY_PUBLIC_MODEL_ID": "test-gateway"}
            for role, server in models.items():
                settings[role.upper() + "_LLM_URL"] = f"http://127.0.0.1:{server.server_port}"
                settings[role.upper() + "_MODEL_ID"] = server.model
            config = site / "gateway.env"
            config.write_text("".join(f"{k}={v}\n" for k, v in settings.items()))
            contracts = site / "endpoint-contracts.json"
            run("probe-endpoints.py", "--config", config, "--output", contracts)
            roles = json.loads(contracts.read_bytes())["roles"]
            self.assertEqual({k: r["model_id"] for k, r in roles.items()},
                             {k: s.model for k, s in models.items()})
            stack.enter_context(service("launch-primary", env, control_port, Path(tmp) / "primary.log"))
            stack.enter_context(service("launch-inbound", env, public_port, Path(tmp) / "inbound.log"))
            self.assertIs(request(public_port, "/health")["ready"], True)
            self.assertEqual([r["id"] for r in request(public_port, "/v1/models")["data"]], ["test-gateway"])
            with self.assertRaises(urllib.error.HTTPError) as invalid:
                request(public_port, "/v1/chat/completions", {"model": "test-gateway", "messages": []})
            self.assertEqual(invalid.exception.code, 400)
            self.assertFalse(any(s.chat_models for s in models.values()))
            body = {"model": "test-gateway", "messages": [{"role": "user", "content": "Report service availability."}],
                    "max_tokens": 128, "stream": False}
            try:
                result = request(public_port, "/v1/chat/completions", body)
            except urllib.error.HTTPError as exc:
                self.fail(f"Chat returned {exc.code}: {exc.read()!r}\n" + (Path(tmp) / "primary.log").read_text()[-4000:])
            self.assertEqual(result["choices"][0]["message"]["content"], ANSWER)
            self.assertEqual(result["choices"][0]["finish_reason"], "stop")
            self.assertEqual(models["primary"].chat_models, [models["primary"].model])
            events = (json.loads(line) for line in (Path(tmp) / "primary.log").read_text().splitlines()
                      if line.startswith("{"))
            reviews = [e for e in events if e.get("event") == "outbound_review_completed"]
            self.assertEqual([(r["verdict"], r["decision_source"]) for r in reviews], [("ACCEPT", "qa-hard-bypass")])
            self.assertEqual(models["outbound"].chat_models, [])

            stream_body = {"model": "test-gateway", "stream": True,
                           "messages": [{"role": "user", "content": "Say hello in one sentence."}]}
            stream_req = urllib.request.Request(
                f"http://127.0.0.1:{public_port}/v1/chat/completions",
                data=json.dumps(stream_body).encode(), headers={"Content-Type": "application/json"})
            with HTTP.open(stream_req, timeout=20) as response:
                self.assertEqual(response.headers.get_content_type(), "text/event-stream")
                data = [line[5:].strip() for line in response.read().splitlines()
                        if line.startswith(b"data:")]
            self.assertEqual(data[-1:], [b"[DONE]"])
            events = [json.loads(item) for item in data[:-1]]
            self.assertFalse(any("error" in event for event in events))
            choices = [choice for event in events for choice in event.get("choices", [])]
            self.assertEqual("".join(c["delta"].get("content") or "" for c in choices), ANSWER)
            self.assertEqual([c["finish_reason"] for c in choices if c.get("finish_reason")], ["stop"])
            self.assertEqual(models["primary"].chat_models, [models["primary"].model] * 2)
