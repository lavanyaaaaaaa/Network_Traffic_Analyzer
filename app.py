import os, socket, uuid, time
from threading import Lock
from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
from werkzeug.utils import secure_filename
from scapy.all import get_if_list, get_if_addr, AsyncSniffer, sniff
from scapy.utils import PcapReader
from analyzer import TrafficAnalyzer

app = Flask(__name__)
CORS(app)

# Upload settings
UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
ALLOWED_EXT = {".pcap", ".pcapng", ".cap"}
MAX_CONTENT_LENGTH = 200 * 1024 * 1024  # 200 MB
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

# Live capture state
analyzer = TrafficAnalyzer(max_packets=2000)
_sniffer = None
_state_lock = Lock()

# Session store for uploaded pcaps
SESSIONS = {}  # sid -> {"id": sid, "name": str, "created": ts, "count": int, "analyzer": TrafficAnalyzer}

def _is_sniffing():
    global _sniffer
    return _sniffer is not None and getattr(_sniffer, "running", False)

def _active_local_ip():
    try:
        import socket as s
        sock = s.socket(s.AF_INET, s.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except Exception:
        return None

def _iface_ip(iface: str):
    try:
        ip = get_if_addr(iface)
        return ip if ip and ip != "0.0.0.0" else None
    except Exception:
        return None

def _resolve_iface_by_ip(ip: str):
    for name in get_if_list():
        if _iface_ip(name) == ip:
            return name
    return None

def _choose_analyzer_for(session_id: str | None) -> TrafficAnalyzer:
    if session_id and session_id in SESSIONS:
        return SESSIONS[session_id]["analyzer"]
    return analyzer

@app.route("/")
def index():
    return render_template("index.html")

@app.get("/interfaces")
def interfaces():
    try:
        active_ip = _active_local_ip()
        out = []
        for name in sorted(get_if_list()):
            ip = _iface_ip(name)
            is_loop = (ip == "127.0.0.1") or (name.lower() in {"lo", "loopback"})
            out.append({
                "name": name,
                "ip": ip,
                "loopback": bool(is_loop),
                "recommended": (ip is not None and ip == active_ip and not is_loop),
            })
        if not any(i["recommended"] for i in out):
            for i in out:
                if i["ip"] and not i["loopback"]:
                    i["recommended"] = True
                    break
        return jsonify(out)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.post("/start")
def start():
    global _sniffer
    body = request.get_json(silent=True) or {}
    iface = body.get("interface") or ""
    want_ip = body.get("ip") or ""
    bpf = body.get("filter")

    if not iface and want_ip:
        iface = _resolve_iface_by_ip(want_ip)
    if not iface:
        return jsonify({"error": "No interface resolved"}), 400
    if iface not in get_if_list():
        return jsonify({"error": f"Interface '{iface}' not found"}), 404

    with _state_lock:
        if _is_sniffing():
            return jsonify({"status": "already_running", "interface": iface}), 200
        analyzer.reset_stats()
        try:
            _sniffer = AsyncSniffer(iface=iface, prn=analyzer.on_packet, store=False, filter=bpf)
            _sniffer.start()
        except Exception as e:
            _sniffer = None
            return jsonify({"error": f"Failed to start capture on {iface}: {e}"}), 500

    return jsonify({"status": "started", "interface": iface, "ip": _iface_ip(iface), "filter": bpf})

@app.post("/stop")
def stop():
    global _sniffer
    with _state_lock:
        if _sniffer is not None:
            try:
                _sniffer.stop()
            finally:
                _sniffer = None
    return jsonify({"status": "stopped"})

@app.get("/data")
def data():
    sid = request.args.get("session")
    a = _choose_analyzer_for(sid)
    return jsonify(a.get_packets())

@app.get("/stats")
def stats():
    sid = request.args.get("session")
    a = _choose_analyzer_for(sid)
    return jsonify(a.get_stats())

@app.post("/probe")
def probe():
    body = request.get_json(silent=True) or {}
    iface = body.get("interface") or ""
    want_ip = body.get("ip") or ""
    if not iface and want_ip:
        iface = _resolve_iface_by_ip(want_ip)
    if not iface:
        return jsonify({"ok": False, "error": "No interface resolved"}), 400
    try:
        sniff(iface=iface, count=0, timeout=1, store=False)
        return jsonify({"ok": True, "interface": iface, "ip": _iface_ip(iface)})
    except Exception as e:
        return jsonify({"ok": False, "interface": iface, "error": str(e)}), 200

def _allowed_file(filename: str) -> bool:
    ext = os.path.splitext(filename)[1].lower()
    return ext in ALLOWED_EXT

@app.post("/upload")
def upload():
    if "pcap" not in request.files:
        return jsonify({"error": "No file part 'pcap'"}), 400
    f = request.files["pcap"]
    if f.filename == "":
        return jsonify({"error": "No selected file"}), 400
    if not _allowed_file(f.filename):
        return jsonify({"error": "Unsupported file type"}), 400

    fname = secure_filename(f.filename)
    sid = str(uuid.uuid4())
    save_path = os.path.join(UPLOAD_FOLDER, f"{sid}_{fname}")
    f.save(save_path)

    a = TrafficAnalyzer(max_packets=20000)
    count = 0
    try:
        with PcapReader(save_path) as pr:
            for pkt in pr:
                a.on_packet(pkt)
                count += 1
                if count % 200000 == 0:
                    # avoid keeping huge sessions in memory forever
                    break
    except Exception as e:
        return jsonify({"error": f"Failed to parse PCAP: {e}"}), 500

    SESSIONS[sid] = {"id": sid, "name": fname, "created": int(time.time()), "count": count, "analyzer": a}
    return jsonify({"ok": True, "session": {"id": sid, "name": fname, "count": count}})

@app.get("/sessions")
def sessions():
    out = []
    for s in SESSIONS.values():
        out.append({"id": s["id"], "name": s["name"], "created": s["created"], "count": s["count"]})
    # newest first
    out.sort(key=lambda x: x["created"], reverse=True)
    return jsonify(out)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)), debug=False)
