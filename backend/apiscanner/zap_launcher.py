# apiscanner/zap_launcher.py
import os
import time
import subprocess
import socket
import shlex
import signal
import shutil
from zapv2 import ZAPv2

# configurable via env
ZAP_PORT = int(os.environ.get("ZAP_PORT", 8090))
ZAP_API_KEY = os.environ.get("ZAP_API_KEY", "changeme")
ZAP_BASE = f"http://127.0.0.1:{ZAP_PORT}"
START_TIMEOUT = int(os.environ.get("ZAP_START_TIMEOUT", 60))
LOG_FILE = os.path.expanduser(os.environ.get("ZAP_LAUNCHER_LOG", "~/zap_launcher.log"))

DEFAULT_JAVA_HEAP = os.environ.get("ZAP_JAVA_HEAP", "2048m")
DEFAULT_SPIDER_THREADS = int(os.environ.get("ZAP_SPIDER_THREADS", 8))
DEFAULT_SPIDER_MAX_DEPTH = int(os.environ.get("ZAP_SPIDER_MAX_DEPTH", 3))
DEFAULT_PSCAN_MAX_ALERTS = int(os.environ.get("ZAP_PSCAN_MAX_ALERTS", 5000))


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except Exception:
        return False


def _is_zap_running():
    try:
        zap = ZAPv2(apikey=ZAP_API_KEY, proxies={"http": ZAP_BASE, "https": ZAP_BASE})
        # this will raise if unreachable
        _ = zap.core.version
        return True
    except Exception:
        return _port_open("127.0.0.1", ZAP_PORT)


def _find_zap_path():
    # prefer env override
    env_path = os.environ.get("ZAP_PATH")
    if env_path and os.path.exists(env_path):
        return env_path

    # check PATH
    zap_sh = shutil.which("zap.sh") or shutil.which("ZAP")
    if zap_sh:
        return zap_sh

    # common mac/linux locations
    candidates = [
        "/Applications/ZAP.app/Contents/MacOS/ZAP.sh",
        "/usr/local/bin/zap.sh",
        "/opt/zaproxy/zap.sh",
        "/snap/bin/zap",
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    return None


def start_zap(wait=True, timeout=START_TIMEOUT, heap=DEFAULT_JAVA_HEAP, extra_jvm_opts=None, extra_configs=None):
    if _is_zap_running():
        return True

    zap_path = _find_zap_path()
    if not zap_path:
        raise FileNotFoundError("ZAP start script not found. Set ZAP_PATH or install ZAP and ensure zap.sh is on PATH.")

    env = os.environ.copy()
    jvm_opts = []
    if heap:
        jvm_opts.append(f"-Xmx{heap}")
    jvm_opts.append("-XX:+UseG1GC")
    if extra_jvm_opts:
        jvm_opts.extend(extra_jvm_opts)

    existing = env.get("JAVA_TOOL_OPTIONS", "").strip()
    env["JAVA_TOOL_OPTIONS"] = f"{' '.join(jvm_opts)} {existing}".strip()
    env["ZAP_JAVA_OPTS"] = env["JAVA_TOOL_OPTIONS"]

    args = [zap_path, "-daemon", "-port", str(ZAP_PORT), "-host", "127.0.0.1", "-config", f"api.key={ZAP_API_KEY}"]

    default_configs = {
        "spider.threadCount": str(DEFAULT_SPIDER_THREADS),
        "spider.maxDepth": str(DEFAULT_SPIDER_MAX_DEPTH),
        "pscan.maxAlerts": str(DEFAULT_PSCAN_MAX_ALERTS),
    }
    merged = default_configs.copy()
    if extra_configs:
        merged.update(extra_configs)
    for k, v in merged.items():
        args += ["-config", f"{k}={v}"]

    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    lf = open(LOG_FILE, "ab")

    # start process detached
    subprocess.Popen(args, env=env, stdout=lf, stderr=lf, close_fds=True)

    if not wait:
        return True

    start = time.time()
    while time.time() - start < timeout:
        if _is_zap_running():
            return True
        time.sleep(1)
    raise TimeoutError(f"Timed out waiting for ZAP to start. Check log: {LOG_FILE}")


def stop_zap(graceful=True, timeout=15):
    if not _is_zap_running():
        return True
    # try pkill patterns, then attempt to kill java processes containing 'zap'
    try:
        subprocess.run(["pkill", "-f", "zap-.*jar"], check=False)
        subprocess.run(["pkill", "-f", "org.zaproxy"], check=False)
    except Exception:
        pass

    # fallback: kill java lines containing 'zap'
    try:
        out = subprocess.check_output(["ps", "aux"], text=True)
        for line in out.splitlines():
            if "zap" in line.lower() and "java" in line.lower():
                parts = line.split()
                pid = int(parts[1])
                try:
                    os.kill(pid, signal.SIGTERM)
                except Exception:
                    pass
    except Exception:
        pass

    start = time.time()
    while _is_zap_running() and (time.time() - start) < timeout:
        time.sleep(0.5)

    return not _is_zap_running()


def get_zap_client():
    if not _is_zap_running():
        start_zap(wait=True)
    return ZAPv2(apikey=ZAP_API_KEY, proxies={"http": ZAP_BASE, "https": ZAP_BASE})


if __name__ == "__main__":
    print("zap_launcher info")
    print("ZAP_BASE:", ZAP_BASE)
    print("LOG_FILE:", LOG_FILE)
    print("is running:", _is_zap_running())
