"""Capture real Windows loopback packets using TShark, while running the lab client.

Prereqs: Wireshark + Npcap, both servers running, certificates generated.
Example: python capture.py --list
         python capture.py --interface 5 --mode both
"""
import argparse
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent


def find_tshark() -> str:
    found = shutil.which("tshark")
    if found:
        return found
    if os.name == "nt":
        path = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Wireshark" / "tshark.exe"
        if path.exists():
            return str(path)
    raise SystemExit("TShark not found. Install Wireshark + Npcap (including loopback capture).")


def ensure_server(port: int) -> None:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass
    except OSError as exc:
        raise SystemExit(f"No server at localhost:{port}. Start 'python server.py{' --https' if port == 8443 else ''}' in its own terminal. Details: {exc}")


def capture(tshark: str, interface: str, mode: str, overwrite: bool) -> None:
    port = 8000 if mode == "http" else 8443
    ensure_server(port)
    pcap = ROOT / f"{mode}.pcap"
    if pcap.exists() and not overwrite:
        raise SystemExit(f"{pcap.name} exists; pass --overwrite only if you intend to replace it.")
    if pcap.exists():
        pcap.unlink()

    args = [tshark, "-i", interface, "-f", f"tcp port {port}",
            "-F", "pcap", "-a", "duration:7", "-w", str(pcap), "-q"]
    print("Starting capture:", pcap.name, "on interface", interface, "port", port, flush=True)
    proc = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(2.0)  # Allow Npcap/dumpcap to initialize before first SYN
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Capture exited too early. {stderr}")
        env = os.environ.copy()
        if mode == "https":
            # Python's ssl explicitly consumes this variable in client.py.
            env["SSLKEYLOGFILE"] = str(ROOT / "tls-secrets.keylog")
        subprocess.run([sys.executable, str(ROOT / "client.py"), mode],
                       cwd=ROOT, env=env, check=True)
        stderr = proc.communicate(timeout=12)[1]
        if proc.returncode != 0:
            raise RuntimeError(f"TShark failed with status {proc.returncode}: {stderr}")
        if not pcap.exists() or pcap.stat().st_size < 100:
            raise RuntimeError("Capture missing/empty. Check you selected the Windows loopback interface.")
        # pcap magic values (little/big endian, micro/nano second variants)
        magic = pcap.read_bytes()[:4]
        if magic not in (bytes.fromhex(x) for x in ('d4c3b2a1','a1b2c3d4','4d3cb2a1','a1b23c4d')):
            raise RuntimeError(f"Capture is not classic .pcap (magic {magic.hex()}).")
        print(f"Saved REAL capture {pcap.name} ({pcap.stat().st_size:,} bytes)")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="list capture interface numbers")
    parser.add_argument("--interface", help="TShark interface ID for Adapter for loopback traffic capture")
    parser.add_argument("--mode", choices=["http", "https", "both"], default="both")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    tshark = find_tshark()
    if args.list:
        subprocess.run([tshark, "-D"], check=True)
        return
    if not args.interface:
        parser.error("Choose loopback interface from 'python capture.py --list' and supply --interface NUMBER")
    for mode in (["http", "https"] if args.mode == "both" else [args.mode]):
        capture(tshark, args.interface, mode, args.overwrite)


if __name__ == "__main__":
    main()
