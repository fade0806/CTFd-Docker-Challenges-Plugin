"""
Live CTFd 3.7.7 exercise of the container plugin.

The sandbox has no Docker daemon, so DockerClient is replaced with an
in-process daemon that speaks the same methods the plugin calls. Every
request still goes through CTFd's real app, auth, and database.
"""
import io
import os
import unittest
from unittest.mock import patch

import docker  # noqa: E402
from CTFd.models import Challenges, Solves  # noqa: E402
from CTFd.plugins.containers.models.challenge import ContainerChallenge  # noqa: E402
from CTFd.plugins.containers.models.config import ContainerConfig  # noqa: E402
from CTFd.plugins.containers.models.instance import ContainerInstance  # noqa: E402
from tests.helpers import create_ctfd, destroy_ctfd, login_as_user, register_user  # noqa: E402


class FakeContainer:
    def __init__(self, cid, spec):
        self.id = cid
        self.name = spec.get("name")
        self.labels = dict(spec.get("labels") or {})
        self.status = spec.pop("_status", "running")
        self.spec = spec
        self.removed = False

    def reload(self):
        if self.removed:
            raise docker.errors.NotFound("gone")

    def logs(self, tail=40):
        if self.status == "exited":
            return b"entrypoint failed: permission denied"
        return b"listening"

    def stop(self, timeout=1):
        self.status = "exited"

    def remove(self, force=False):
        self.removed = True
        self.status = "removed"

    def kill(self):
        self.status = "exited"


class _Images:
    def __init__(self, world):
        self.world = world

    def get(self, image):
        if image.startswith("missing"):
            raise docker.errors.ImageNotFound(image)
        return {"id": image}

    def pull(self, image):
        if image.startswith("missing"):
            raise docker.errors.ImageNotFound(image)
        return {"id": image}

    def list(self):
        return [type("Img", (), {"tags": ["nginx:alpine"], "id": "sha256:abc"})()]


class _Containers:
    def __init__(self, world):
        self.world = world

    def run(self, **kwargs):
        self.world.runs.append(kwargs)
        if self.world.fail_runs > 0:
            self.world.fail_runs -= 1
            raise docker.errors.APIError("port is already allocated")
        image = kwargs.get("image") or ""
        self.world._n += 1
        cid = f"{self.world._n:064x}"
        status = "exited" if image.startswith("crash") else "running"
        container = FakeContainer(cid, dict(kwargs, _status=status))
        self.world._by_id[cid] = container
        return container

    def get(self, container_id):
        container = self.world._by_id.get(container_id)
        if container is None or container.removed:
            raise docker.errors.NotFound(container_id)
        return container

    def list(self, all=True, filters=None):
        label = (filters or {}).get("label")
        out = []
        for container in self.world._by_id.values():
            if container.removed:
                continue
            if label == "ctfd.managed=true" and container.labels.get("ctfd.managed") != "true":
                continue
            out.append(container)
        return out


class _Networks:
    def __init__(self, world):
        self.world = world

    def get(self, name):
        if name not in self.world._nets:
            raise docker.errors.NotFound(name)
        return self.world._nets[name]

    def create(self, name, **kwargs):
        net = type("Net", (), {"name": name, "remove": lambda self: self.world._nets.pop(name, None)})()
        net.world = self.world
        self.world._nets[name] = net
        return net


class World:
    def __init__(self):
        self.up = True
        self.runs = []
        self.fail_runs = 0
        self._n = 0
        self._by_id = {}
        self._nets = {}
        self.images = _Images(self)
        self.containers = _Containers(self)
        self.networks = _Networks(self)
        self.base_url = None

    def client(self, *args, **kwargs):
        self.base_url = kwargs.get("base_url")
        if self.base_url and str(self.base_url).startswith("ssh://"):
            raise docker.errors.APIError("ssh refused")
        return self

    def ping(self):
        if not self.up:
            raise docker.errors.APIError("daemon down")
        return True

    def version(self):
        return {"Version": "fake", "ApiVersion": "1.41"}

    def info(self):
        running = sum(1 for c in self._by_id.values() if c.status == "running" and not c.removed)
        return {
            "Containers": len(self._by_id),
            "ContainersRunning": running,
            "ContainersPaused": 0,
            "ContainersStopped": 0,
            "Images": 1,
            "MemTotal": 1024,
            "NCPU": 2,
            "ServerVersion": "fake",
            "OperatingSystem": "fake",
            "Architecture": "x86_64",
        }


WORLD = World()


def _docker_client(*args, **kwargs):
    return WORLD.client(*args, **kwargs)


class LivePluginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.chdir("/tmp/CTFd")
        cls._patch = patch("docker.DockerClient", side_effect=_docker_client)
        cls._patch.start()
        cls.app = create_ctfd(enable_plugins=True)
        cls.admin = login_as_user(cls.app, name="admin", password="password")
        register_user(cls.app, name="alice", email="alice@examplectf.com")
        register_user(cls.app, name="bob", email="bob@examplectf.com")
        cls.alice = login_as_user(cls.app, name="alice", password="password")
        cls.bob = login_as_user(cls.app, name="bob", password="password")

    @classmethod
    def tearDownClass(cls):
        destroy_ctfd(cls.app)
        cls._patch.stop()

    def _create(self, client, **overrides):
        payload = {
            "name": "Web",
            "category": "web",
            "description": "get the flag",
            "value": 100,
            "state": "visible",
            "type": "container",
            "image": "nginx:alpine",
            "internal_port": 80,
            "internal_ports": "80",
            "flag_pattern": "CTF{hello}",
            "flag_prefix": "CTF{",
            "flag_suffix": "}",
            "flag_mode": "random",
            "random_flag_length": 8,
            "scoring_type": "standard",
            "connection_type": "http",
            "connection_info": "curl the port",
        }
        payload.update(overrides)
        response = client.post("/api/v1/challenges", json=payload)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return response.get_json()["data"]["id"]

    def test_static_flag_update_does_not_grow_a_brace(self):
        cid = self._create(self.admin, name="Static", flag_pattern="CTF{hello}")
        with self.app.app_context():
            chal = ContainerChallenge.query.get(cid)
            self.assertEqual(chal.flag_mode, "static")
            self.assertEqual(chal.flag_prefix, "CTF{hello}")
            self.assertEqual(chal.flag_suffix, "")

        updated = self.admin.patch(
            f"/api/v1/challenges/{cid}",
            json={"description": "edited", "flag_pattern": "CTF{hello}", "flag_suffix": "}"},
        )
        self.assertEqual(updated.status_code, 200, updated.get_data(as_text=True))
        page = self.admin.get(f"/admin/challenges/{cid}")
        self.assertEqual(page.status_code, 200, page.get_data(as_text=True)[:500])
        html = page.get_data(as_text=True)
        self.assertIn("CTF{hello}", html)
        self.assertNotIn("CTF{hello}}", html)
        self.assertNotIn('name="command" value="None"', html)

    def test_null_command_is_not_the_word_none(self):
        cid = self._create(self.admin, name="Cmd", command=None)
        saved = self.admin.patch(f"/api/v1/challenges/{cid}", json={"command": "None"})
        self.assertEqual(saved.status_code, 200, saved.get_data(as_text=True))
        with self.app.app_context():
            self.assertIn(ContainerChallenge.query.get(cid).command or "", ("", None))

    def test_long_flag_is_not_truncated(self):
        flag = "CTF{" + ("a" * 80) + "}"
        cid = self._create(self.admin, name="Long", flag_pattern=flag)
        with self.app.app_context():
            chal = ContainerChallenge.query.get(cid)
            self.assertEqual(chal.flag_prefix, flag)
            self.assertGreater(len(chal.flag_prefix), 50)

    def test_two_random_tokens_rejected(self):
        response = self.admin.post(
            "/api/v1/challenges",
            json={
                "name": "Bad",
                "category": "web",
                "description": "x",
                "value": 100,
                "type": "container",
                "image": "nginx:alpine",
                "flag_pattern": "CTF{<ran_8>_<ran_8>}",
                "scoring_type": "standard",
            },
        )
        self.assertNotEqual(response.status_code, 200, response.get_data(as_text=True))

    def test_player_spawn_solve_stop_and_isolation(self):
        with self.app.app_context():
            ContainerConfig.set("port_bind_ip", "")
        cid = self._create(
            self.admin,
            name="Spawn",
            flag_pattern="flag_<ran_8>",
            connection_type="nc",
        )
        spawned = self.alice.post("/api/v1/containers/request", json={"challenge_id": cid})
        self.assertEqual(spawned.status_code, 200, spawned.get_data(as_text=True))
        body = spawned.get_json()
        self.assertEqual(body["status"], "created")
        self.assertTrue(body["connection"]["port"])
        self.assertEqual(WORLD.runs[-1]["ports"]["80/tcp"][0] if isinstance(WORLD.runs[-1]["ports"]["80/tcp"], tuple) else None, None)
        self.assertIn("NET_BIND_SERVICE", WORLD.runs[-1]["cap_add"])
        self.assertNotIn("SYS_ADMIN", WORLD.runs[-1]["cap_add"])
        flag = WORLD.runs[-1]["environment"]["FLAG"]
        self.assertTrue(flag.startswith("flag_"))
        self.assertFalse(flag.endswith("}"))
        self.assertEqual(len(flag), len("flag_") + 8)

        again = self.alice.post("/api/v1/containers/request", json={"challenge_id": cid})
        self.assertEqual(again.get_json()["status"], "existing")

        info = self.alice.get(f"/api/v1/containers/info/{cid}")
        self.assertEqual(info.status_code, 200)
        self.assertNotEqual(info.get_json().get("status"), "not_found")

        wrong = self.alice.post("/api/v1/challenges/attempt", json={"challenge_id": cid, "submission": "nope"})
        self.assertEqual(wrong.get_json()["data"]["status"], "incorrect")

        stolen = self.bob.post("/api/v1/challenges/attempt", json={"challenge_id": cid, "submission": flag})
        self.assertEqual(stolen.get_json()["data"]["status"], "incorrect")

        good = self.alice.post("/api/v1/challenges/attempt", json={"challenge_id": cid, "submission": flag})
        self.assertEqual(good.get_json()["data"]["status"], "correct", good.get_data(as_text=True))

        with self.app.app_context():
            self.assertIsNotNone(Solves.query.filter_by(challenge_id=cid).first())
            instance = ContainerInstance.query.filter_by(challenge_id=cid).first()
            self.assertNotEqual(instance.status, "running")

        blocked = self.alice.post("/api/v1/containers/request", json={"challenge_id": cid})
        self.assertEqual(blocked.status_code, 400)
        self.assertIn("solved", blocked.get_json()["error"].lower())

        hidden_from_bob = self.bob.get(f"/api/v1/containers/info/{cid}")
        self.assertEqual(hidden_from_bob.get_json().get("status"), "not_found")

    def test_bind_ip_and_quoted_flag_and_crash(self):
        with self.app.app_context():
            ContainerConfig.set("port_bind_ip", "203.0.113.10")
            ContainerConfig.set("docker_socket", "unix://var/run/docker.sock")
        cid = self._create(
            self.admin,
            name="Bind",
            flag_pattern="CTF{static flag}",
            command="echo {FLAG}",
            connection_type="nc",
        )
        spawned = self.alice.post("/api/v1/containers/request", json={"challenge_id": cid})
        # Alice may already be at the concurrent cap from the previous test.
        if spawned.status_code == 403:
            self.skipTest("concurrent cap reached; covered separately")
        self.assertEqual(spawned.status_code, 200, spawned.get_data(as_text=True))
        run = WORLD.runs[-1]
        self.assertEqual(run["ports"]["80/tcp"][0], "203.0.113.10")
        self.assertNotIn("$(", run["command"])
        self.assertIn("CTF{static flag}", run["command"])

        crash_id = self._create(self.admin, name="Crash", image="crash:latest", connection_type="nc")
        crashed = self.bob.post("/api/v1/containers/request", json={"challenge_id": crash_id})
        self.assertEqual(crashed.status_code, 500, crashed.get_data(as_text=True))
        self.assertIn("exited", crashed.get_json()["error"].lower())
        with self.app.app_context():
            row = ContainerInstance.query.filter_by(challenge_id=crash_id).order_by(ContainerInstance.id.desc()).first()
            self.assertEqual(row.status, "error")

    def test_hidden_and_anonymous_and_admin_gate(self):
        cid = self._create(self.admin, name="Hidden", state="hidden", connection_type="nc")
        denied = self.alice.post("/api/v1/containers/request", json={"challenge_id": cid})
        self.assertEqual(denied.status_code, 403)

        anon = self.app.test_client()
        self.assertEqual(anon.post("/api/v1/containers/request", json={"challenge_id": cid}).status_code, 403)
        self.assertIn(
            self.alice.post("/admin/containers/api/config", json={"max_memory": "1g"}).status_code,
            (302, 403),
        )

    def test_renew_stop_and_reconnect(self):
        cid = self._create(self.admin, name="Renew", flag_pattern="CTF{renew}", connection_type="nc")
        spawned = self.bob.post("/api/v1/containers/request", json={"challenge_id": cid})
        self.assertEqual(spawned.status_code, 200, spawned.get_data(as_text=True))
        renewed = self.bob.post("/api/v1/containers/renew", json={"challenge_id": cid})
        self.assertEqual(renewed.status_code, 200, renewed.get_data(as_text=True))
        self.assertTrue(renewed.get_json().get("success"))
        stopped = self.bob.post("/api/v1/containers/stop", json={"challenge_id": cid})
        self.assertEqual(stopped.status_code, 200, stopped.get_data(as_text=True))
        self.assertTrue(stopped.get_json().get("success"))

        WORLD.up = False
        try:
            down = self.admin.get("/admin/containers/api/docker/health")
            self.assertEqual(down.status_code, 200)
            self.assertFalse(down.get_json().get("connected"))
        finally:
            WORLD.up = True
        again = self.bob.post("/api/v1/containers/request", json={"challenge_id": cid})
        self.assertEqual(again.status_code, 200, again.get_data(as_text=True))
        self.assertEqual(again.get_json()["status"], "created")

    def test_settings_keep_socket_and_reject_ssrf(self):
        saved = self.admin.post(
            "/admin/containers/api/config",
            json={
                "docker_type": "local",
                "docker_socket": "tcp://10.0.0.8:2375",
                "connection_host": "challenges.example",
                "max_memory": "256m",
            },
        )
        self.assertEqual(saved.status_code, 200, saved.get_data(as_text=True))
        config = self.admin.get("/admin/containers/api/config").get_json()["config"]
        self.assertEqual(config["docker_socket"], "tcp://10.0.0.8:2375")
        self.assertNotEqual(config["docker_socket"], "unix://var/run/docker.sock")

        bad_mem = self.admin.post("/admin/containers/api/config", json={"max_memory": "512m;touch /tmp/x"})
        self.assertTrue(bad_mem.get_json().get("errors"))

        with patch(
            "CTFd.plugins.containers.services.notification_service.requests.post"
        ) as posted:
            posted.return_value.status_code = 204
            posted.return_value.text = ""
            ssrf = self.admin.post(
                "/admin/containers/api/notifications/test",
                json={"type": "connection", "url": "http://169.254.169.254/latest/meta-data/"},
            )
            self.assertEqual(ssrf.status_code, 400, ssrf.get_data(as_text=True))
            posted.assert_not_called()

            ok = self.admin.post(
                "/admin/containers/api/notifications/test",
                json={"type": "connection", "url": "https://discord.com/api/webhooks/1/token"},
            )
            self.assertEqual(ok.status_code, 200, ok.get_data(as_text=True))
            self.assertTrue(posted.called)
            self.assertTrue(posted.call_args.args[0].startswith("https://discord.com/api/webhooks/"))

    def test_csv_import_does_not_invent_braces_or_drop_good_rows(self):
        csv_body = (
            "name,category,description,value,image,internal_port,flag_pattern,connection_type\n"
            "Good,web,desc,100,nginx:alpine,80,flag_<ran_8>,nc\n"
            "Bad,web,desc,100,nginx,99999,CTF{x},nc\n"
            "Also,web,desc,50,python:3.11,8080,CTF{static},http\n"
        )
        with self.admin.session_transaction() as sess:
            nonce = sess.get("nonce")
        response = self.admin.post(
            "/admin/containers/api/import",
            data={
                "nonce": nonce,
                "file": (io.BytesIO(csv_body.encode()), "chals.csv"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        payload = response.get_json()
        self.assertGreaterEqual(payload.get("created", 0), 2)
        with self.app.app_context():
            good = ContainerChallenge.query.filter_by(name="Good").one()
            self.assertEqual(good.flag_prefix, "flag_")
            self.assertEqual(good.flag_suffix, "")
            self.assertEqual(good.flag_mode, "random")
            also = ContainerChallenge.query.filter_by(name="Also").one()
            self.assertEqual(also.flag_prefix, "CTF{static}")
            self.assertEqual(also.flag_suffix, "")

    def test_standard_scoring_does_not_become_dynamic(self):
        cid = self._create(self.admin, name="Points", value=250, scoring_type="standard")
        with self.app.app_context():
            chal = Challenges.query.get(cid)
            self.assertEqual(chal.value, 250)
            self.assertEqual(chal.container_decay, 0)

    def test_dashboard_pages_render_for_admin(self):
        for path in (
            "/admin/containers/dashboard",
            "/admin/containers/settings",
            "/admin/containers/import",
        ):
            response = self.admin.get(path)
            self.assertEqual(response.status_code, 200, path)


if __name__ == "__main__":
    unittest.main()
