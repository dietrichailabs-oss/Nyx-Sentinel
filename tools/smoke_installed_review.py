"""Installed Ubuntu review-service acceptance on an authorized disposable runner.

This is an actual dpkg/apt/systemd lifecycle check, not enforcement. Never run
on a developer PC, self-hosted runner, pull request, or existing installation.
The existing native enforcement isolation guard is not involved or changed.
"""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from ipaddress import ip_network

ROOT = Path(__file__).resolve().parents[1]
UNIT = "nyx-sentinel-review-preview.service"
PACKAGES = ("nyx-sentinel-preview", "nyx-sentinel-review-preview")
STATE = Path("/run/nyx-sentinel-review")
SERVICE_ROOT = Path("/usr/lib/nyx-sentinel-review-preview")
DESKTOP_ROOT = Path("/usr/lib/nyx-sentinel-preview")
UNIT_FILE = Path("/usr/lib/systemd/system") / UNIT
UID, GID = 65534, 65534

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def command(*args, check=True, timeout=30, **kwargs):
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kwargs)
    if check and r.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} exited {r.returncode}: {r.stderr[-2000:]} {r.stdout[-2000:]}")
    return r

def property_value(key):
    return command("systemctl", "show", UNIT, "-p", key, "--value").stdout.strip()

def installed(package):
    r = command("dpkg-query", "-W", "-f=$" + "{db:Status-Status}", package, check=False)
    return r.returncode == 0 and r.stdout == "installed"

def journal(invocation):
    return command("journalctl", "--no-pager", "-o", "cat",
                   "_SYSTEMD_INVOCATION_ID=" + invocation).stdout

def await_condition(predicate, message, seconds=12):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        result = predicate()
        if result:
            return result
        time.sleep(0.1)
    raise RuntimeError(message)

def start():
    command("systemctl", "start", UNIT)
    invocation = property_value("InvocationID")
    require(len(invocation) == 32 and int(invocation, 16) != 0, "missing unit invocation ID")
    await_condition(lambda: "REVIEW_SERVICE_READY_INACTIVE" in journal(invocation),
                    "installed service did not report readiness")
    return invocation

def stopped(invocation, marker):
    await_condition(lambda: property_value("MainPID") == "0" and
                    marker in journal(invocation), "terminal marker or process exit not confirmed")
    require(property_value("ActiveState") == "inactive", "unit not inactive")
    require(not (STATE / "review.sock").exists(), "socket cleanup not confirmed")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized-disposable-host", action="store_true", required=True)
    parser.add_argument("desktop", type=Path)
    parser.add_argument("review", type=Path)
    args = parser.parse_args()
    require(os.geteuid() == 0 and sys.platform == "linux", "existing administrator required")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.environ.get("GITHUB_REPOSITORY") == "dietrichailabs-oss/Nyx-Sentinel" and
            os.environ.get("GITHUB_EVENT_NAME") == "push" and
            os.environ.get("GITHUB_REF") == "refs/heads/engineering/m0.17-native-ci",
            "authorized hosted development push only")
    require(Path("/proc/1/comm").read_text().strip() == "systemd", "systemd PID1 required")
    require(not any(installed(p) for p in PACKAGES), "existing installation retained")
    require(not any(p.exists() or p.is_symlink() for p in
                    (STATE, UNIT_FILE, SERVICE_ROOT, DESKTOP_ROOT, Path("/usr/bin/nyx-sentinel-preview"))),
            "existing service or state retained")
    require(property_value("LoadState") == "not-found", "existing unit retained")
    paths = [args.desktop.resolve(strict=True), args.review.resolve(strict=True)]
    for package, path in zip(PACKAGES, paths):
        require(command("dpkg-deb", "-f", str(path), "Package").stdout.strip() == package,
                "unexpected package identity")
        require(command("dpkg-deb", "-f", str(path), "Architecture").stdout.strip() == "amd64",
                "unexpected package architecture")
        # No package-supplied maintainer scripts may start or enable a service.
        import tempfile
        with tempfile.TemporaryDirectory(prefix="nyx-control-") as work:
            command("dpkg-deb", "-e", str(path), work)
            require({p.name for p in Path(work).iterdir()} == {"control"},
                    "unexpected package maintainer payload")

    sys.path.insert(0, str(ROOT))
    from nyx_sentinel.enforcement import build_plan
    from nyx_sentinel.ranges import RangeRecord
    from nyx_sentinel.lab_control import encode_plan
    net = ip_network("8.8.8.0/24")
    plan = build_plan([RangeRecord(int(net.network_address), int(net.broadcast_address), 4)],
                      essential=["1.1.1.1"], lease_seconds=5)
    results = []
    def passed(name):
        results.append(name)
        print("PASS:", name, flush=True)

    def settings(lifetime=60, digest=plan.digest):
        cfg = STATE / "service.json"
        if cfg.exists():
            require(cfg.is_file() and not cfg.is_symlink() and cfg.stat().st_uid == 0,
                    "unexpected configuration identity")
        cfg.write_text(json.dumps(dict(client_uid=UID, client_gid=GID,
                                       digest=digest, lifetime=lifetime)))
        cfg.chmod(0o600)

    def client(uid=UID, digest=plan.digest, exercise=False):
        argv = ["/usr/bin/nyx-sentinel-preview", "review-client",
                "--review-directory", str(STATE), "--service-uid", "0",
                "--client-gid", str(GID), "--approve-digest", digest]
        if exercise:
            argv.append("--exercise-review")
        return command(*argv, check=False, user=uid, group=GID, extra_groups=[],
                       env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8"})

    def client_state(expected, **kwargs):
        r = client(**kwargs)
        require(r.returncode == 0 and not r.stderr, "installed client failed: " + r.stderr)
        obj = json.loads(r.stdout)
        require(obj["state"] == expected and obj["digest"] == plan.digest and
                obj["firewall_active"] is False and obj["traffic_verified"] is False,
                "unexpected installed client result")

    owns_state = False
    attempted_install = False
    try:
        attempted_install = True
        # The hosted Ubuntu image lacks the desktop Tk/psutil dependencies.
        # Refresh signed distribution metadata and allow normal apt downloads;
        # do not disable signature verification or dependency checks.
        command("apt-get", "-o", "Acquire::Retries=2", "update", timeout=180,
                env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
        command("apt-get", "-o", "Acquire::Retries=2", "-y", "--no-install-recommends", "install",
                *map(str, paths), timeout=180, env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
        require(all(installed(p) for p in PACKAGES), "package installation not confirmed")
        command("systemctl", "daemon-reload")
        require(property_value("ActiveState") == "inactive" and property_value("MainPID") == "0",
                "unexpected automatic service start")
        require(property_value("UnitFileState") == "static", "unit is not static")
        require(UNIT_FILE.read_bytes() ==
                (ROOT / "packaging/linux/review" / UNIT).read_bytes(), "installed unit differs from source")
        require(not STATE.exists(), "unexpected automatic state provisioning")
        for p in (SERVICE_ROOT, DESKTOP_ROOT, UNIT_FILE):
            require(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022,
                    "installed privileged payload not protected")
        passed("actual apt installation; static inactive unit, no automatic state or start")

        STATE.mkdir(mode=0o750)
        owns_state = True
        os.chown(STATE, 0, GID)
        (STATE / "approved-plan.json").write_bytes(encode_plan(plan))
        (STATE / "approved-plan.json").chmod(0o600)
        settings()
        invocation = start()
        pid = int(property_value("MainPID"))
        require(pid > 1, "invalid service PID")
        proc = Path("/proc") / str(pid)
        status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
        require(int(status["CapEff"].strip(), 16) == int(status["CapBnd"].strip(), 16) == 1,
                "installed service capability mismatch")
        require(status["NoNewPrivs"].strip() == "1", "NoNewPrivs missing")
        require(os.readlink(proc / "ns/net") != os.readlink("/proc/1/ns/net"),
                "installed private network namespace missing")
        passed("installed systemd process: CAP_CHOWN only, NoNewPrivs, distinct network namespace")

        r = client(uid=65533)
        require(r.returncode == 2, "wrong UID accepted or failed unexpectedly")
        client_state("READY_FOR_REVIEW")
        r = client(digest="f" * 64, exercise=True)
        require(r.returncode == 2 and "digest mismatch" in r.stderr, "wrong digest not refused")
        client_state("READY_FOR_REVIEW")
        passed("installed authenticated client: same-group wrong UID and wrong digest refused")
        client_state("CANCELLED", exercise=True)
        stopped(invocation, "REVIEW_SERVICE_CLOSED CANCELLED")
        require((STATE / "review.lock").is_file(), "persistent generation lock missing")
        passed("actual installed cross-namespace review/cancel, clean process and socket exit")

        invocation = start()
        command("systemctl", "stop", UNIT)
        stopped(invocation, "REVIEW_SERVICE_CLOSED STOPPED")
        passed("explicit systemd stop and owned socket cleanup")

        settings(lifetime=5)
        invocation = start()
        stopped(invocation, "REVIEW_SERVICE_CLOSED SERVICE_DEADLINE")
        passed("installed service deadline, no restart and clean socket exit")
    finally:
        if attempted_install:
            if installed(PACKAGES[1]):
                command("systemctl", "stop", UNIT)
                require(property_value("MainPID") == "0", "service remains alive; package retained")
            if owns_state:
                require(not (STATE / "review.sock").exists() and not (STATE / "review.sock").is_symlink(),
                        "unexpected socket retained for inspection")
                for name in ("service.json", "approved-plan.json", "review.lock"):
                    path = STATE / name
                    if path.exists():
                        info = path.lstat()
                        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1,
                                "unexpected state retained")
                        path.unlink()
                STATE.rmdir()
            present = [p for p in PACKAGES if installed(p)]
            if present:
                command("apt-get", "-y", "remove", *present, timeout=180,
                        env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
                command("systemctl", "daemon-reload")
    require(not any(installed(p) for p in PACKAGES) and
            not any(p.exists() for p in (STATE, UNIT_FILE, SERVICE_ROOT, DESKTOP_ROOT)),
            "package removal or state cleanup not confirmed")
    require(property_value("LoadState") == "not-found", "removed unit still loaded")
    passed("actual apt removal, unit and payload absent")
    print(json.dumps({"status": "INSTALLED_REVIEW_LIFECYCLE_PASS", "checks": results,
                      "scope": "inactive review service only; no firewall activation or installed enforcement"}))

if __name__ == "__main__":
    main()
