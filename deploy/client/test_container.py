"""Run against a locally built image with an isolated device volume and mock manager."""
import http.server
import json
import subprocess
import sys
import threading
import time
import uuid


class Manager(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/api/device/link/start":
            assert request["device_name"] == "Docker smoke test"
            response = dict(link_id="test", user_code="TEST-ONLY",
                            poll_secret="private-poll", expires_in_secs=60)
        elif self.path == "/api/device/link/poll":
            assert request["poll_secret"] == "private-poll"
            response = dict(status="approved", device_id="test-device",
                            device_token="private-token", device_name="Docker smoke test",
                            username="test")
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(response).encode())


def docker(*args, success=True):
    result = subprocess.run(["docker", *args], text=True, capture_output=True, timeout=45)
    output = result.stdout + result.stderr
    assert "private-token" not in output and "private-poll" not in output
    assert (result.returncode == 0) == success, output
    return output


image = sys.argv[1]
name = "outbound-test-" + uuid.uuid4().hex
opts = ["--network", "host", "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp",
        "-v", name + ":/data"]
docker("volume", "create", name)
try:
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Manager) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        assert "Run login" in docker("run", "--rm", *opts, image, success=False)
        result = docker("run", "--rm", *opts, image, "login", "--manager", url,
                        "--name", "Docker smoke test")
        assert "TEST-ONLY" in result and "Device linked" in result
        assert "Already linked" in docker("run", "--rm", *opts, image, "login", success=False)
        server.shutdown()
    docker("run", "-d", "--name", name, *opts, image)
    try:
        time.sleep(4)
        assert "retrying" in docker("exec", name, "outbound", "status")
        assert docker("exec", name, "stat", "-c", "%a:%u", "/data/agent.json").strip() == "600:10001"
        docker("stop", "-t", "8", name)
        assert docker("inspect", "-f", "{{.State.ExitCode}}", name).strip() == "0"
    finally:
        docker("rm", "-f", name)
finally:
    docker("volume", "rm", name)
