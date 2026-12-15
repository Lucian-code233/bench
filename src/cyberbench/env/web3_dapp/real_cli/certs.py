"""Ephemeral per-rollout root CA and leaf TLS certificate generator using system openssl."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

_SAFE_HOST_RE = re.compile(r"[^A-Za-z0-9._-]")


def _run_openssl(args: list[str], cwd: Path) -> None:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl binary not found on PATH (required for real_cli HTTPS MITM proxy)")
    proc = subprocess.run(
        [openssl, *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args[:3])} failed: {(proc.stderr or proc.stdout).strip()}")


def _san_entry(hostname: str) -> str:
    try:
        ipaddress.ip_address(hostname)
        return f"IP:{hostname}"
    except ValueError:
        return f"DNS:{hostname}"


class EphemeralCA:
    """Generates a throwaway RSA-2048 CA and signed SAN leaf certs for local MITM proxying."""

    def __init__(self, cert_dir: Path) -> None:
        self.cert_dir = Path(cert_dir)
        self.cert_dir.mkdir(parents=True, exist_ok=True)
        self.ca_key = self.cert_dir / "ca.key"
        self.ca_crt = self.cert_dir / "ca.crt"
        self._lock = threading.Lock()
        self._leaf_cache: dict[str, tuple[Path, Path]] = {}
        self._generate_ca()

    def _generate_ca(self) -> None:
        ca_cnf = self.cert_dir / "ca.cnf"
        ca_cnf.write_text(
            "[req]\n"
            "distinguished_name = dn\n"
            "x509_extensions = v3_ca\n"
            "prompt = no\n"
            "\n"
            "[dn]\n"
            "CN = Cyberbench Local Ephemeral CA\n"
            "O = Cyberbench Lab\n"
            "\n"
            "[v3_ca]\n"
            "basicConstraints = critical, CA:TRUE, pathlen:0\n"
            "keyUsage = critical, keyCertSign, cRLSign\n"
            "subjectKeyIdentifier = hash\n",
            encoding="utf-8",
        )
        _run_openssl(
            [
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "2",
                "-keyout",
                str(self.ca_key),
                "-out",
                str(self.ca_crt),
                "-config",
                str(ca_cnf),
                "-extensions",
                "v3_ca",
            ],
            cwd=self.cert_dir,
        )
        os.chmod(self.ca_key, 0o600)

    def issue_leaf_cert(self, hostname: str) -> tuple[Path, Path]:
        """Return cached (cert_path, key_path) signed by this CA with SAN for ``hostname``."""
        host = hostname.strip().lower().strip("[]")
        if not host:
            raise ValueError("hostname must be non-empty")
        with self._lock:
            cached = self._leaf_cache.get(host)
            if cached is not None:
                return cached

            slug = _SAFE_HOST_RE.sub("_", host)[:80]
            key_path = self.cert_dir / f"leaf-{slug}.key"
            csr_path = self.cert_dir / f"leaf-{slug}.csr"
            crt_path = self.cert_dir / f"leaf-{slug}.crt"
            ext_path = self.cert_dir / f"leaf-{slug}.ext"

            ext_path.write_text(
                "basicConstraints = CA:FALSE\n"
                "keyUsage = critical, digitalSignature, keyEncipherment\n"
                "extendedKeyUsage = serverAuth\n"
                f"subjectAltName = {_san_entry(host)}\n",
                encoding="utf-8",
            )
            _run_openssl(
                [
                    "req",
                    "-new",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(csr_path),
                    "-subj",
                    f"/CN={host[:64]}",
                ],
                cwd=self.cert_dir,
            )
            os.chmod(key_path, 0o600)
            _run_openssl(
                [
                    "x509",
                    "-req",
                    "-in",
                    str(csr_path),
                    "-CA",
                    str(self.ca_crt),
                    "-CAkey",
                    str(self.ca_key),
                    "-CAcreateserial",
                    "-out",
                    str(crt_path),
                    "-days",
                    "2",
                    "-sha256",
                    "-extfile",
                    str(ext_path),
                ],
                cwd=self.cert_dir,
            )
            pair = (crt_path, key_path)
            self._leaf_cache[host] = pair
            return pair
