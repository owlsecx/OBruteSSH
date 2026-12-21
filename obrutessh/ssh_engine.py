from __future__ import annotations
from .deps import Dict, List, Optional, datetime, paramiko, socket, time
from .constants import DEFAULT_POST_CMDS
from .helpers import _load_private_key, fingerprint_banner

# ══════════════════════════════════════════════════════════════════════════════
#  SSH ENGINE
# ══════════════════════════════════════════════════════════════════════════════

class SSHEngine:

    # ── Port pre-scan ─────────────────────────────────────────────────────────
    @staticmethod
    def is_ssh_alive(host: str, port: int = 22,
                     timeout: float = 2.0) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

    # ── Grab raw SSH banner ────────────────────────────────────────────────────
    @staticmethod
    def grab_banner(host: str, port: int, timeout: float = 3.0) -> str:
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                s.settimeout(timeout)
                banner = s.recv(256).decode(errors="replace").strip()
                return banner
        except Exception:
            return ""

    # ── Password auth ──────────────────────────────────────────────────────────
    @staticmethod
    def try_password(host: str, port: int, username: str, password: str,
                     timeout: float = 5.0, post_cmds: bool = False,
                     cmd_list: Optional[List[str]] = None,
                     retries: int = 1) -> Dict:
        result = {
            "host": host, "port": port,
            "username": username, "password": password,
            "key_file": "", "mode": "password",
            "status": "FAILED", "error": "",
            "banner": "", "fingerprint": "",
            "cmd_output": {}, "duration": 0.0,
            "ts": datetime.now().isoformat(),
            "note": "",
        }
        for attempt in range(max(1, retries + 1)):  # retries=N means N retries after 1st attempt
            t0 = time.monotonic()
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(
                    hostname=host, port=port,
                    username=username, password=password,
                    timeout=timeout,
                    banner_timeout=timeout,
                    auth_timeout=timeout,
                    allow_agent=False,
                    look_for_keys=False)
                transport = client.get_transport()
                if transport and transport.is_active():
                    raw_banner = str(transport.get_banner() or "")
                    result["status"]      = "SUCCESS"
                    result["banner"]      = raw_banner
                    result["fingerprint"] = fingerprint_banner(raw_banner)
                    result["duration"]    = round(time.monotonic() - t0, 2)
                    if post_cmds:
                        result["cmd_output"] = SSHEngine._run_cmds(
                            client, cmd_list or DEFAULT_POST_CMDS)
                break
            except paramiko.AuthenticationException:
                result["error"] = "Auth failed"
                break
            except paramiko.SSHException as e:
                result["error"] = f"SSH: {str(e)[:80]}"
                if attempt < retries:
                    time.sleep(0.5)
            except socket.timeout:
                result["error"] = "Timeout"
                if attempt < retries:
                    time.sleep(0.5)
            except ConnectionRefusedError:
                result["error"] = "Connection refused"
                break
            except OSError as e:
                result["error"] = f"OS: {str(e)[:80]}"
                break
            except Exception as e:
                result["error"] = f"{type(e).__name__}: {str(e)[:80]}"
                break
            finally:
                result["duration"] = round(time.monotonic() - t0, 2)
                try: client.close()
                except Exception: pass
        return result

    # ── Key auth ───────────────────────────────────────────────────────────────
    @staticmethod
    def try_key(host: str, port: int, username: str,
                key_path: str, passphrase: Optional[str],
                timeout: float = 5.0,
                post_cmds: bool = False,
                cmd_list: Optional[List[str]] = None) -> Dict:
        result = {
            "host": host, "port": port,
            "username": username, "password": "",
            "key_file": str(key_path), "mode": "key",   # full path for live shell
            "status": "FAILED", "error": "",
            "banner": "", "fingerprint": "",
            "cmd_output": {}, "duration": 0.0,
            "ts": datetime.now().isoformat(),
            "note": "",
        }
        t0 = time.monotonic()
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            key = _load_private_key(key_path, passphrase)
            if key is None:
                result["error"] = "Could not parse key file"
                return result

            client.connect(
                hostname=host, port=port,
                username=username, pkey=key,
                timeout=timeout, banner_timeout=timeout,
                auth_timeout=timeout,
                allow_agent=False, look_for_keys=False)
            transport = client.get_transport()
            if transport and transport.is_active():
                raw_banner = str(transport.get_banner() or "")
                result["status"]      = "SUCCESS"
                result["banner"]      = raw_banner
                result["fingerprint"] = fingerprint_banner(raw_banner)
                result["duration"]    = round(time.monotonic() - t0, 2)
                if post_cmds:
                    result["cmd_output"] = SSHEngine._run_cmds(
                        client, cmd_list or DEFAULT_POST_CMDS)
        except paramiko.AuthenticationException:
            result["error"] = "Key auth failed"
        except Exception as e:
            result["error"] = f"{type(e).__name__}: {str(e)[:80]}"
        finally:
            result["duration"] = round(time.monotonic() - t0, 2)
            try: client.close()
            except Exception: pass
        return result

    # ── Post-auth runner ───────────────────────────────────────────────────────
    @staticmethod
    def _run_cmds(client: paramiko.SSHClient,
                  cmd_list: List[str]) -> Dict:
        out = {}
        for cmd in cmd_list:
            try:
                _, stdout, stderr = client.exec_command(cmd, timeout=8)
                o = stdout.read().decode(errors="replace").strip()
                e = stderr.read().decode(errors="replace").strip()
                out[cmd] = o if o else (e if e else "")
            except Exception as ex:
                out[cmd] = f"ERR: {ex}"
        return out

    # ── Interactive shell command ──────────────────────────────────────────────
    @staticmethod
    def run_single_cmd(host: str, port: int, username: str,
                       password: str, key_path: Optional[str],
                       passphrase: Optional[str],
                       cmd: str, timeout: float = 10.0) -> str:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            if key_path:
                key = _load_private_key(key_path, passphrase)
                if key is None:
                    return "ERROR: Could not parse key file"
                client.connect(hostname=host, port=port,
                                username=username, pkey=key,
                                timeout=timeout, allow_agent=False,
                                look_for_keys=False)
            else:
                client.connect(hostname=host, port=port,
                                username=username, password=password,
                                timeout=timeout, allow_agent=False,
                                look_for_keys=False)
            _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            o = stdout.read().decode(errors="replace").strip()
            e = stderr.read().decode(errors="replace").strip()
            return o if o else e
        except Exception as e:
            return f"ERROR: {e}"
        finally:
            try: client.close()
            except Exception: pass
