#!/usr/bin/env python3
"""Checker hidup proxy-list kita (fork bowowiwendi/proxy-list).

Mengambil daftar dari fork, menguji sampel bounded lewat koneksi nyata
ke httpbin.org/ip, menyimpan yang hidup + latency ke alive.json/alive.txt.
Jangan pakai proxy publik untuk data sensitif/login.
"""
import argparse, concurrent.futures, json, random, socket, time
from datetime import datetime, timezone
from pathlib import Path
import requests

BASE = "https://raw.githubusercontent.com/bowowiwendi/proxy-list/main"
HERE = Path(__file__).resolve().parent

def fetch(path):
    r = requests.get(f"{BASE}/{path}", timeout=30)
    if r.status_code != 200:
        return []
    return [l.strip() for l in r.text.splitlines() if ":" in l.strip()]

def test_http(proxy, timeout):
    s = requests.Session(); s.trust_env = False
    t0 = time.time()
    r = s.get("http://httpbin.org/ip", proxies={"http": f"http://{proxy}"}, timeout=timeout)
    return r.json().get("origin", ""), round((time.time() - t0) * 1000)

def _recv_all(sock):
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 8192:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data

def test_socks(proxy, version, timeout):
    host, port = proxy.rsplit(":", 1)
    t0 = time.time()
    with socket.create_connection((host, int(port)), timeout=timeout) as sock:
        sock.settimeout(timeout)
        if version == 5:
            sock.sendall(b"\x05\x01\x00")
            if sock.recv(2) != b"\x05\x00":
                raise ConnectionError("socks5 auth ditolak")
            target = b"httpbin.org"
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(target)]) + target + (80).to_bytes(2, "big"))
            head = sock.recv(4)
            if len(head) < 2 or head[1] != 0:
                raise ConnectionError("socks5 connect gagal")
            atyp = head[3]
            sock.recv({1: 4, 3: sock.recv(1)[0], 4: 16}.get(atyp, 0) + 2)
        else:  # socks4a
            sock.sendall(b"\x04\x01" + (80).to_bytes(2, "big") + b"\x00\x00\x00\x01\x00httpbin.org\x00")
            resp = sock.recv(8)
            if len(resp) < 2 or resp[1] != 0x5A:
                raise ConnectionError("socks4 connect gagal")
        sock.sendall(b"GET /ip HTTP/1.0\r\nHost: httpbin.org\r\n\r\n")
        data = _recv_all(sock).decode("latin1", "ignore")
    if '"origin"' not in data:
        raise ConnectionError("respons bukan echo IP")
    origin = data.split('"origin"')[1].split('"')[1]
    return origin, round((time.time() - t0) * 1000)

def check(item, timeout):
    proto, proxy = item
    try:
        if proto == "http":
            origin, ms = test_http(proxy, timeout)
        else:
            origin, ms = test_socks(proxy, 5 if proto == "socks5" else 4, timeout)
        return {"proxy": proxy, "protocol": proto, "latency_ms": ms, "exit_ip": origin}
    except Exception:
        return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=400)
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--workers", type=int, default=60)
    ap.add_argument("--seed", type=int, default=None, help="default: tanggal hari ini (sampel bergilir)")
    args = ap.parse_args()
    seed = args.seed if args.seed is not None else int(datetime.now().strftime("%Y%m%d"))
    rng = random.Random(seed)

    pool = []
    id_http = fetch("output/by-country/id-http.txt")
    id_s4 = fetch("output/by-country/id-socks4.txt")
    pool += [("http", p) for p in id_http]
    pool += [("socks4", p) for p in id_s4]
    rest = max(0, args.limit - len(pool))
    if rest:
        http_all = fetch("http.txt"); rng.shuffle(http_all)
        socks5_all = fetch("socks5.txt"); rng.shuffle(socks5_all)
        pool += [("http", p) for p in http_all[: rest * 2 // 3]]
        pool += [("socks5", p) for p in socks5_all[: rest - rest * 2 // 3]]
    pool = list(dict.fromkeys(pool))[: args.limit]

    alive = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for res in ex.map(lambda it: check(it, args.timeout), pool):
            if res:
                alive.append(res)
    alive.sort(key=lambda x: x["latency_ms"])
    out = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "tested": len(pool), "alive": len(alive), "seed": seed,
        "indonesia_in_pool": len(id_http) + len(id_s4),
        "proxies": alive,
    }
    (HERE / "alive.json").write_text(json.dumps(out, indent=1))
    (HERE / "alive.txt").write_text("\n".join(f"{a['protocol']}://{a['proxy']}" for a in alive) + "\n")
    print(json.dumps({k: out[k] for k in ("checked_at", "tested", "alive", "indonesia_in_pool")}))
    for a in alive[:10]:
        print(a["protocol"], a["proxy"], a["latency_ms"], "ms exit", a["exit_ip"])

if __name__ == "__main__":
    main()
