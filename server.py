# -*- coding: utf-8 -*-
"""人工智能导论「学—练—评—诊」教学支持系统 —— 后端服务（零依赖版）

仅用 Python 标准库（http.server + sqlite3），无需安装 Flask 等任何第三方包。
一个进程同时做两件事：
  1. 托管 index.html / student.html / teacher.html 等静态页面
  2. 提供 /api/db 读写接口，把全班数据集中存到 data.db（SQLite）

学生手机（连接与老师电脑相同的 WiFi）访问局域网地址，数据都写进
老师电脑上的同一个 data.db，教师端打开即可汇总全班学情。

运行：python server.py           -> http://localhost:8000
      python server.py 8001      -> 指定端口
环境变量 PORT 也可指定端口（云平台常用）。
"""
import os, sys, json, time, socket, sqlite3, threading, urllib.request, urllib.error
import secrets, hashlib, hmac, shutil, base64, uuid, traceback, re, gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
# DATA_DIR：可写数据目录。本地运行时就等于代码目录；
# 云平台（Render 等）挂持久磁盘时用环境变量指到挂载点（如 /var/data），
# 这样重新部署不会把 data.db / 作品附件 / 备份冲掉。
DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR") or BASE)
try:
    os.makedirs(DATA_DIR, exist_ok=True)
except Exception:
    pass
DEFAULT_TEACHER_PASS = "ai2026"   # 与前端 js/data.js 的 TEACHER_PASS 保持一致

# CORS_ORIGINS：允许跨域调用 API 的前端地址（逗号分隔；设为 * 表示不限制）。
# 前端单独部署到 Netlify 时，在这里填 https://<你的站点>.netlify.app；本地开发填 http://localhost:8888 之类。
# 鉴权靠 X-Auth-Token 头，不用 Cookie，所以允许跨域不会带来"带着登录态被偷用"的风险。
_allow = (os.environ.get("CORS_ORIGINS") or "").strip()
if _allow == "*":
    ALLOW_ORIGINS = "*"
else:
    ALLOW_ORIGINS = [x.strip().rstrip("/") for x in _allow.split(",") if x.strip()]
DB = os.path.join(DATA_DIR, "data.db")
TUNNEL_FILE = os.path.join(DATA_DIR, "tunnel_url.txt")
try:
    PORT = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8000"))
except Exception:
    PORT = 8000

_tunnel_url = ""
_db_lock = threading.Lock()

# ================= 会话与鉴权 =================
# 之前所有写接口都没有鉴权：任何连上同一 WiFi（或拿到隧道地址）的浏览器
# 都能直接改成绩、清名单。这里加最小可用的会话令牌机制：
#   - 教师登录 → teacher 令牌，可写全部数据
#   - 学生登录 → student 令牌，只能写自己那一份 progress/qa/works/签到/建议
SESSIONS = {}
_SESS_LOCK = threading.Lock()
SESSION_TTL = 12 * 3600
SESS_FILE = os.path.join(DATA_DIR, "sessions.json")
SECRET_META_KEYS = ("teacherPass", "teacherPassHash")


def _save_sessions_locked():
    """把未过期会话落到磁盘：服务重启后不用全班重新登录"""
    try:
        now = time.time()
        alive = {t: s for t, s in SESSIONS.items() if s.get("exp", 0) > now}
        tmp = SESS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(alive, f)
        os.replace(tmp, SESS_FILE)
    except Exception:
        pass


def load_sessions():
    """启动时恢复会话（文件不存在/损坏都不影响启动）"""
    try:
        if not os.path.exists(SESS_FILE):
            return 0
        with open(SESS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return 0
        now = time.time()
        with _SESS_LOCK:
            for t, s in data.items():
                if not isinstance(s, dict):
                    continue
                if s.get("exp", 0) > now and s.get("role") in ("teacher", "student"):
                    SESSIONS[str(t)] = s
        return len(SESSIONS)
    except Exception:
        return 0


def new_session(role, sid=None):
    tok = secrets.token_hex(16)
    with _SESS_LOCK:
        SESSIONS[tok] = {"role": role, "sid": sid, "exp": time.time() + SESSION_TTL}
        _save_sessions_locked()
    return tok


def get_session(tok):
    if not tok:
        return None
    with _SESS_LOCK:
        s = SESSIONS.get(tok)
        if not s:
            return None
        if s["exp"] < time.time():
            SESSIONS.pop(tok, None)
            return None
        return dict(s)


def hash_pass(pw, salt=None, iters=120000):
    salt = salt or secrets.token_hex(8)
    dk = hashlib.pbkdf2_hmac("sha256", str(pw).encode("utf-8"), salt.encode("utf-8"), iters)
    return "pbkdf2$%d$%s$%s" % (iters, salt, dk.hex())


def verify_pass(pw, stored):
    try:
        parts = str(stored).split("$")
        if len(parts) == 4 and parts[0] == "pbkdf2":
            iters, salt, want = int(parts[1]), parts[2], parts[3]
            dk = hashlib.pbkdf2_hmac("sha256", str(pw).encode("utf-8"), salt.encode("utf-8"), iters)
            return hmac.compare_digest(dk.hex(), want)
    except Exception:
        return False
    return False


def public_state(db):
    """对外返回的数据一律抹掉口令字段，避免任何人从 /api/db 读到教师口令。"""
    if not isinstance(db, dict):
        return db
    out = json.loads(json.dumps(db))
    meta = out.get("meta")
    if isinstance(meta, dict):
        for k in SECRET_META_KEYS:
            meta.pop(k, None)
    return out


def _to_int(v, lo=0, hi=100):
    try:
        n = int(float(v))
    except (TypeError, ValueError):
        n = 0
    return max(lo, min(hi, n))


def student_scoped(state, sid, cur=None):
    """学生令牌只能提交自己那部分数据，其余键一律丢弃（服务端保留现值）。"""
    if not isinstance(state, dict):
        return {}
    out = {"meta": {"updatedAt": int((state.get("meta") or {}).get("updatedAt") or 0)}}
    p = (state.get("progress") or {}).get(sid)
    if isinstance(p, dict):
        out["progress"] = {sid: p}
    for key in ("qa", "works"):
        arr = [x for x in (state.get(key) or []) if str((x or {}).get("sid")) == sid]
        if arr:
            out[key] = arr
    ck = (state.get("checkinRecords") or {}).get(sid)
    if ck:
        out["checkinRecords"] = {sid: ck}
    adv = (state.get("aiAdvice") or {}).get(sid)
    if adv:
        out["aiAdvice"] = {sid: adv}

    # —— OPC 小组：学生可申请建组 / 改组，但审批权在教师，状态由服务端强制 ——
    cur_opc = {}
    for g in ((cur or {}).get("opc") or []):
        if isinstance(g, dict) and g.get("id"):
            cur_opc[str(g.get("id"))] = g
    now_ms = int(time.time() * 1000)
    out_opc = []
    for g in (state.get("opc") or []):
        if not isinstance(g, dict):
            continue
        gid = str(g.get("id") or "")
        if not gid:
            continue
        members = [m for m in (g.get("members") or []) if isinstance(m, dict) and m.get("sid")]
        if sid not in set(str(m.get("sid")) for m in members):
            continue          # 只能提交自己参与的小组
        prog = g.get("progress") or {}
        item = {
            "id": gid,
            "name": str(g.get("name") or "").strip()[:60],
            "task": str(g.get("task") or "")[:2000],
            "members": [{"sid": str(m.get("sid")),
                         "name": str(m.get("name") or "")[:30],
                         "role": str(m.get("role") or "")[:40]} for m in members],
            "progress": {"stage": str(prog.get("stage") or "未启动")[:20],
                         "percent": _to_int(prog.get("percent"), 0, 100),
                         "note": str(prog.get("note") or "")[:1000]},
            "submittedBy": sid,
            "submittedAt": now_ms,
            "updatedAt": now_ms,
        }
        old = cur_opc.get(gid)
        same_shape = (old is not None
                      and str(old.get("status") or "approved") == "approved"
                      and old.get("name") == item["name"]
                      and old.get("task") == item["task"]
                      and sorted(str(m.get("sid")) for m in (old.get("members") or []))
                      == sorted(m["sid"] for m in item["members"]))
        if same_shape:
            # 已通过的小组，学生只改阶段/完成度/说明 → 保持通过，不打断上课
            item["status"] = "approved"
            if old.get("review"):
                item["review"] = old["review"]
            item["submittedAt"] = old.get("submittedAt") or now_ms
            if old.get("ai"):
                item["ai"] = old["ai"]
            if old.get("aiReview"):
                item["aiReview"] = old["aiReview"]
        else:
            # 新建或改了组名/任务/成员 → 一律回到待审批；学生不能自带审批结论
            item["status"] = "pending"
        out_opc.append(item)
    if out_opc:
        out["opc"] = out_opc

    # —— 3-2-1 课堂小结：学生只能提交自己的那份（服务端按学号截留）——
    i32 = (state.get("inter321") or {}).get(sid)
    if isinstance(i32, dict):
        out["inter321"] = {sid: i32}

    # —— AI 自主问答：学生只能写自己的会话（服务端按学号截留，防冒名/改别人的）——
    my_chats = [c for c in (state.get("chatLog") or [])
                if isinstance(c, dict) and str(c.get("sid") or "") == str(sid)]
    if my_chats:
        out["chatLog"] = my_chats
    return out


# ================= 读侧视图（公网部署必需：不同身份只看该看的） =================
def roster_view(db):
    """未登录也能看的最小集合：登录页的「专业→班级→学号」级联 + 名单够用了。
    绝不包含成绩、作品、问答、签到明细。"""
    db = db or {}
    meta = db.get("meta") if isinstance(db.get("meta"), dict) else {}
    students = []
    for s in (db.get("students") or []):
        if not isinstance(s, dict):
            continue
        students.append({"sid": str(s.get("sid") or ""),
                         "name": str(s.get("name") or ""),
                         "major": str(s.get("major") or ""),
                         "className": str(s.get("className") or "")})
    st = db.get("checkinState") if isinstance(db.get("checkinState"), dict) else {}
    return {
        "students": students,
        "checkinState": {"active": bool(st.get("active")),
                         "startAt": int(st.get("startAt") or 0),
                         "lateAfterMin": int(st.get("lateAfterMin") or 5),
                         "qrSec": max(10, min(300, int(st.get("qrSec") or 30)))},
        "meta": {"updatedAt": int(meta.get("updatedAt") or 0),
                 "classCode": str(meta.get("classCode") or "")},
    }


def student_view(db, sid):
    """学生令牌：名单 + 自己那份明细 + 课堂公共状态（不含别人的成绩/作品）。"""
    db = db or {}
    sid = str(sid or "")
    out = roster_view(db)
    meta = db.get("meta") if isinstance(db.get("meta"), dict) else {}
    out["meta"]["classCode"] = ""
    out["meta"]["name"] = ""
    for s in out["students"]:
        if s["sid"] == sid:
            out["meta"]["name"] = s["name"]
            break

    p = (db.get("progress") or {}).get(sid)
    if isinstance(p, dict):
        out["progress"] = {sid: p}
    for key in ("qa", "works"):
        arr = [x for x in (db.get(key) or []) if isinstance(x, dict) and str(x.get("sid")) == sid]
        if arr:
            out[key] = arr
    adv = (db.get("aiAdvice") or {}).get(sid)
    if adv:
        out["aiAdvice"] = {sid: adv}
    i32 = (db.get("inter321") or {}).get(sid)
    if isinstance(i32, dict):
        out["inter321"] = {sid: i32}
    chats = [c for c in (db.get("chatLog") or [])
             if isinstance(c, dict) and str(c.get("sid")) == sid]
    if chats:
        out["chatLog"] = chats
    logs = [x for x in (db.get("listenLog") or [])
            if isinstance(x, dict) and str(x.get("sid")) == sid]
    if logs:
        out["listenLog"] = logs
    my_opc = []
    for g in (db.get("opc") or []):
        if not isinstance(g, dict):
            continue
        if sid in set(str((m or {}).get("sid")) for m in (g.get("members") or [])):
            my_opc.append(g)
    if my_opc:
        out["opc"] = my_opc
    i32s = db.get("inter321State") if isinstance(db.get("inter321State"), dict) else {}
    out["inter321State"] = {
        "round": int(i32s.get("round") or 0),
        "active": bool(i32s.get("active")),
        "openedAt": int(i32s.get("openedAt") or 0),
    }
    if isinstance(db.get("workGradeCfg"), dict):
        out["workGradeCfg"] = db["workGradeCfg"]

    # 签到：只带自己的记录 + 全班汇总数字（前端「已签 N 人」用）
    recs = db.get("checkinRecords") if isinstance(db.get("checkinRecords"), dict) else {}
    mine = recs.get(sid)
    out["checkinRecords"] = {sid: mine} if mine else {}
    out["checkinStats"] = {"total": len(out["students"]), "signed": len(recs)}

    # 教师公告：全班可见（置顶在前，其余按时间倒序）
    notices = [n for n in (db.get("notices") or []) if isinstance(n, dict)]
    notices.sort(key=lambda x: (0 if x.get("pinned") else 1, -int(x.get("time") or 0)))
    out["notices"] = notices[:100]
    return out


def ensure_class_code(db):
    """课堂口令：首启自动生成 6 位，存 meta.classCode（教师端可改）。"""
    if not isinstance(db, dict):
        return ""
    meta = db.get("meta")
    if not isinstance(meta, dict):
        meta = {}
        db["meta"] = meta
    code = str(meta.get("classCode") or "").strip()
    if not code:
        code = "".join(secrets.choice("0123456789") for _ in range(6))
        meta["classCode"] = code
    return code


_LOGIN_IP_FAILS = {}
_LOGIN_SID_FAILS = {}
_LOGIN_LOCK = threading.Lock()
# 只统计“失败”的尝试：一个教室几十台手机常常共用一个出口 IP（学校 WiFi / 运营商 CGNAT），
# 旧实现把成功登录也计数，第 13 个学生就被 429 挡住，表现为“登录闪退、用不了”。
LOGIN_IP_LIMIT = 40        # 同一出口 IP 每分钟最多 40 次失败
LOGIN_SID_LIMIT = 8        # 同一学号 5 分钟内最多 8 次失败（防单点爆破口令）
LOGIN_TEACHER_LIMIT = 12   # 教师口令：同一 IP 每分钟最多 12 次失败


def _fail_list(bucket, key, now_t, win):
    arr = [t for t in (bucket.get(key) or []) if now_t - t < win]
    if arr:
        bucket[key] = arr
    else:
        bucket.pop(key, None)
    return arr


def login_blocked(key, sid=None, ip_limit=None):
    """返回 (是否拦截, 范围, 还需等待秒数)。key 一般传 "s:"+ip / "t:"+ip。"""
    ip_limit = ip_limit or LOGIN_IP_LIMIT
    now_t = time.time()
    with _LOGIN_LOCK:
        arr = _fail_list(_LOGIN_IP_FAILS, key, now_t, 60)
        if len(arr) >= ip_limit:
            return True, "ip", max(1, int(60 - (now_t - arr[0])) + 1)
        if sid:
            arr2 = _fail_list(_LOGIN_SID_FAILS, str(sid), now_t, 300)
            if len(arr2) >= LOGIN_SID_LIMIT:
                return True, "sid", max(1, int(300 - (now_t - arr2[0])) + 1)
    return False, "", 0


def login_fail(key, sid=None):
    now_t = time.time()
    with _LOGIN_LOCK:
        _LOGIN_IP_FAILS.setdefault(key, []).append(now_t)
        if sid:
            _LOGIN_SID_FAILS.setdefault(str(sid), []).append(now_t)
        if len(_LOGIN_IP_FAILS) > 2000:
            for k in [k for k, v in _LOGIN_IP_FAILS.items() if not v or now_t - v[-1] > 300]:
                _LOGIN_IP_FAILS.pop(k, None)
        if len(_LOGIN_SID_FAILS) > 2000:
            for k in [k for k, v in _LOGIN_SID_FAILS.items() if not v or now_t - v[-1] > 1800]:
                _LOGIN_SID_FAILS.pop(k, None)


def login_ok(key, sid=None):
    """成功登录：清掉该学号的失败计数；同 IP 的失败记录保留，继续压制爆破。"""
    with _LOGIN_LOCK:
        if sid:
            _LOGIN_SID_FAILS.pop(str(sid), None)


# ================= AI 调用限流 =================
# 一个学生连点十次“AI 帮我安排”就是十次真实计费请求，额度很容易被打空。
_AI_HITS = {}
_AI_LOCK = threading.Lock()
AI_LIMIT = 20      # 每窗口最多 20 次
AI_WINDOW = 60     # 窗口 60 秒


def ai_allowed(key):
    now_t = time.time()
    with _AI_LOCK:
        arr = [t for t in _AI_HITS.get(key, []) if now_t - t < AI_WINDOW]
        if len(arr) >= AI_LIMIT:
            _AI_HITS[key] = arr
            return False
        arr.append(now_t)
        _AI_HITS[key] = arr
        if len(_AI_HITS) > 500:      # 防止字典无限增长
            for k in [k for k, v in _AI_HITS.items() if not v or now_t - v[-1] > 600]:
                _AI_HITS.pop(k, None)
        return True


# ================= 自动备份 =================
BACKUP_DIR = os.path.join(DATA_DIR, "backup")
BACKUP_KEEP = 24


def backup_once(tag="auto"):
    """用 SQLite 官方 backup 接口做一致性快照（服务运行中也不会拷到半写状态）。"""
    try:
        if not os.path.exists(DB):
            return None
        os.makedirs(BACKUP_DIR, exist_ok=True)
        name = "data-%s-%s.db" % (time.strftime("%Y%m%d-%H%M%S"), tag)
        dst = os.path.join(BACKUP_DIR, name)
        src = sqlite3.connect("file:%s?mode=ro" % DB.replace("\\", "/"), uri=True)
        out = sqlite3.connect(dst)
        with out:
            src.backup(out)
        src.close(); out.close()
        files = sorted([f for f in os.listdir(BACKUP_DIR) if f.endswith(".db")])
        for old in files[:-BACKUP_KEEP]:
            try:
                os.remove(os.path.join(BACKUP_DIR, old))
            except Exception:
                pass
        return name
    except Exception:
        return None


def backup_loop():
    while True:
        time.sleep(1800)
        backup_once("auto")


# ================= 整包导出 / 恢复（换服务器、上云时搬数据用） =================
def _sqlite_snapshot(dst):
    """用 sqlite backup 接口导出一致性快照（服务运行中也能导）。"""
    if not os.path.exists(DB):
        return False
    src = sqlite3.connect("file:%s?mode=ro" % DB.replace("\\", "/"), uri=True)
    out = sqlite3.connect(dst)
    try:
        with out:
            src.backup(out)
        return True
    finally:
        src.close(); out.close()


def export_bundle():
    """把 data.db + works/_shots 打成一个 zip，返回文件路径（失败返回 None）。"""
    import zipfile
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp_db = os.path.join(DATA_DIR, "_export.db")
        if not _sqlite_snapshot(tmp_db):
            return None
        path = os.path.join(DATA_DIR, "_export.zip")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            z.write(tmp_db, "data.db")
            shots = os.path.join(DATA_DIR, "works", "_shots")
            if os.path.isdir(shots):
                for name in sorted(os.listdir(shots)):
                    f = os.path.join(shots, name)
                    if os.path.isfile(f):
                        z.write(f, "works/_shots/" + name)
            vf = VOICE_FILE
            if os.path.isfile(vf):
                z.write(vf, "voice.json")
        try:
            os.remove(tmp_db)
        except Exception:
            pass
        return path
    except Exception:
        traceback.print_exc()
        return None


def restore_bundle(zip_path):
    """恢复整包：校验 zip 里的 data.db 是合法 SQLite，再原子替换本机数据。"""
    import zipfile
    try:
        tmpdir = os.path.join(DATA_DIR, "_restore_tmp")
        if os.path.isdir(tmpdir):
            shutil.rmtree(tmpdir, ignore_errors=True)
        os.makedirs(tmpdir, exist_ok=True)
        with zipfile.ZipFile(zip_path) as z:
            names = z.namelist()
            if "data.db" not in names:
                return {"ok": False, "msg": "压缩包里没有 data.db"}
            z.extract("data.db", tmpdir)
            newdb = os.path.join(tmpdir, "data.db")
            with open(newdb, "rb") as f:
                head = f.read(16)
            if not head.startswith(b"SQLite format 3"):
                return {"ok": False, "msg": "data.db 不是有效的 SQLite 文件"}
            if os.path.exists(DB):
                shutil.copy2(DB, DB + ".bak")
            shutil.move(newdb, DB)
            moved = 0
            shots = os.path.join(DATA_DIR, "works", "_shots")
            os.makedirs(shots, exist_ok=True)
            for n in names:
                if not n.startswith("works/_shots/") or n.endswith("/"):
                    continue
                base = os.path.basename(n)
                if not base:
                    continue
                with z.open(n) as src, open(os.path.join(shots, base), "wb") as dst:
                    shutil.copyfileobj(src, dst)
                moved += 1
            if "voice.json" in names:
                with z.open("voice.json") as src, open(VOICE_FILE, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        shutil.rmtree(tmpdir, ignore_errors=True)
        db = read_state() or {}
        return {"ok": True, "students": len(db.get("students") or []),
                "works": len(db.get("works") or []), "files": moved}
    except Exception:
        traceback.print_exc()
        return {"ok": False, "msg": "恢复失败，详见服务端日志"}


def now():
    return int(time.time() * 1000)


def db_conn():
    conn = sqlite3.connect(DB, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db_conn()
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS app_state(k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        conn.commit()
    finally:
        conn.close()


def read_state(conn=None):
    own = conn is None
    conn = conn or db_conn()
    try:
        row = conn.execute("SELECT v FROM app_state WHERE k='db'").fetchone()
        return json.loads(row["v"]) if row else None
    except Exception:
        return None
    finally:
        if own:
            conn.close()


def write_state(state):
    raw = json.dumps(state, ensure_ascii=False)
    conn = db_conn()
    try:
        conn.execute("INSERT OR REPLACE INTO app_state(k,v) VALUES('db',?)", (raw,))
        conn.commit()
    finally:
        conn.close()


SHOT_DIR = os.path.join(DATA_DIR, "works", "_shots")


def _build_id():
    """把服务端与前端资源的最新修改时间拼成一个版本号：
    前端每次加载都拿它和上次比，变了就自动刷新，避免用户停留在旧页面上。"""
    newest = 0.0
    for rel in ("server.py", "js/common.js", "js/data.js", "js/student.js", "js/teacher.js",
                "js/tutor.js", "css/style.css", "student.html", "teacher.html"):
        try:
            newest = max(newest, os.path.getmtime(os.path.join(BASE, rel)))
        except Exception:
            pass
    return "%x" % int(newest * 1000)


BUILD_ID = _build_id()
BUILD_TS = int(time.time() * 1000)
_IMG_EXT = {"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp", "image/gif": ".gif"}
# mime -> (后缀, 类型, 体积上限 MB)
UPLOAD_KINDS = {
    "image/png": (".png", "image", 8),
    "image/jpeg": (".jpg", "image", 8),
    "image/jpg": (".jpg", "image", 8),
    "image/webp": (".webp", "image", 8),
    "image/gif": (".gif", "image", 8),
    "application/pdf": (".pdf", "pdf", 20),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": (".docx", "docx", 20),
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": (".pptx", "pptx", 30),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": (".xlsx", "xlsx", 20),
    # 老版 Office：浏览器给的是 ms-office 类型，部分环境直接报 octet-stream，统一按扩展名兜底
    "application/msword": (".doc", "doc", 20),
    "application/vnd.ms-powerpoint": (".ppt", "ppt", 30),
    "application/vnd.ms-excel": (".xls", "xls", 20),
    # 视频作品（学生录屏/演示视频），配上截图与说明文档一起提交
    "video/mp4": (".mp4", "video", 60),
    "video/webm": (".webm", "video", 60),
    "video/quicktime": (".mov", "video", 60),
    "video/x-msvideo": (".avi", "video", 60),
}
# 扩展名兜底表（用于 mime 缺失/为 octet-stream 时）
EXT_KINDS = {
    "png": (".png", "image", 8), "jpg": (".jpg", "image", 8), "jpeg": (".jpg", "image", 8),
    "webp": (".webp", "image", 8), "gif": (".gif", "image", 8),
    "pdf": (".pdf", "pdf", 20),
    "doc": (".doc", "doc", 20), "docx": (".docx", "docx", 20),
    "ppt": (".ppt", "ppt", 30), "pptx": (".pptx", "pptx", 30),
    "xls": (".xls", "xls", 20), "xlsx": (".xlsx", "xlsx", 20),
    "mp4": (".mp4", "video", 60), "webm": (".webm", "video", 60),
    "mov": (".mov", "video", 60), "avi": (".avi", "video", 60),
}


def _img_ok(raw):
    """粗判图片完整：截断的 base64 会让浏览器只画出顶部一条。"""
    if len(raw) < 1024:
        return False
    if raw[:3] == b"\xff\xd8\xff":
        return raw.rstrip(b"\x00")[-2:] == b"\xff\xd9"
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        return b"IEND" in raw[-16:]
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return len(raw) > 32
    if raw[:6] in (b"GIF87a", b"GIF89a"):
        return raw[-1:] == b"\x3b"
    return True


def save_data_uri(uri, sid=""):
    """把 dataURL 附件落盘，返回 (相对路径, 类型)；不完整/不支持则 (None, None)。"""
    try:
        head, b64 = uri.split(",", 1)
        mime = head.split(";")[0].split(":", 1)[1].strip().lower()
        info = UPLOAD_KINDS.get(mime)
        if not info:
            return None, None
        ext, kind, _limit = info
        raw = base64.b64decode(b64)
        if kind == "image" and not _img_ok(raw):
            return None, None
        os.makedirs(SHOT_DIR, exist_ok=True)
        name = "%s-%s-%s%s" % (sid or "anon", time.strftime("%Y%m%d-%H%M%S"),
                               uuid.uuid4().hex[:6], ext)
        with open(os.path.join(SHOT_DIR, name), "wb") as f:
            f.write(raw)
        return "works/_shots/" + name, kind
    except Exception:
        return None, None


def extract_shots(db, only_owner=None):
    """把 works[].shot 里的 dataURL 换成文件路径；截断的置空并打 shotBroken。"""
    moved = broken = 0
    for w in (db.get("works") or []):
        if not isinstance(w, dict):
            continue
        shot = w.get("shot")
        if not isinstance(shot, str) or not shot.startswith("data:"):
            continue
        if only_owner and str(w.get("sid")) != str(only_owner):
            continue
        path, kind = save_data_uri(shot, w.get("sid"))
        if path:
            w["shot"] = path
            if kind:
                w["shotKind"] = kind
            w.pop("shotBroken", None)
            moved += 1
        else:
            w["shot"] = None
            w["shotBroken"] = True
            broken += 1
    return moved, broken


def _ip_junk(ip):
    # VPN/代理 TUN（如 Clash 假网段 198.18/19）、链路本地 169.254 等手机无法访问的地址
    return (ip.startswith("127.") or ip.startswith("169.254.")
            or ip.startswith("198.18.") or ip.startswith("198.19."))


def lan_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("223.5.5.5", 80))
        ip = s.getsockname()[0]; s.close()
        if not _ip_junk(ip):
            ips.append(ip)
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips and not _ip_junk(ip):
                ips.append(ip)
    except Exception:
        pass
    return ips or ["127.0.0.1"]


def load_tunnel_url():
    global _tunnel_url
    try:
        with open(TUNNEL_FILE, encoding="utf-8") as f:
            _tunnel_url = f.read().strip()
    except Exception:
        pass


# ---------- AI 答疑：接入真实大模型（OpenAI 兼容接口，密钥只存本机） ----------
AI_CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ai_config.json")
AI_CONFIG_FILE_DATA = os.path.join(DATA_DIR, "ai_config.json") if DATA_DIR else AI_CONFIG_FILE

DEFAULT_AI_SYSTEM = (
    "你是「人工智能导论」课程的 AI 助教，面向本科一年级学生。"
    "要求：① 用中文回答，条理清晰、简洁准确，可用分点和简短示例；"
    "② 先引导思路，练习题不直接给完整答案，帮助同学自己得出结论；"
    "③ 涉及 AI 伦理、隐私、版权时主动提示合规使用；"
    "④ 超出课程范围或不确定的问题，建议同学点「转老师」由教师答疑。"
)


def load_ai_config():
    """读取 AI 配置：优先环境变量（云端部署用），其次 ai_config.json（本机用）。

    环境变量：AI_API_KEY / ZHIPU_API_KEY / GLM_API_KEY（任一即可）、
              AI_BASE_URL（可选）、AI_MODEL（可选）。
    缺失、未启用或字段不全时返回 None。
    """
    cfg = {}
    for path in (AI_CONFIG_FILE_DATA, AI_CONFIG_FILE):
        try:
            with open(path, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict) and loaded:
                cfg = dict(loaded)
                break
        except Exception:
            continue

    env_key = (os.environ.get("AI_API_KEY") or os.environ.get("ZHIPU_API_KEY")
               or os.environ.get("GLM_API_KEY") or "").strip()
    env_base = (os.environ.get("AI_BASE_URL") or "").strip().rstrip("/")
    env_model = (os.environ.get("AI_MODEL") or "").strip()
    if env_key:
        cfg["apiKey"] = env_key
        cfg["enabled"] = True
    if env_base:
        cfg["baseUrl"] = env_base
    if env_model:
        cfg["model"] = env_model

    if not isinstance(cfg, dict) or cfg.get("enabled") is False:
        return None
    key = str(cfg.get("apiKey") or "").strip()
    base = str(cfg.get("baseUrl") or "").strip().rstrip("/") or "https://open.bigmodel.cn/api/paas/v4"
    model = str(cfg.get("model") or "").strip() or "glm-4-flash"
    if not key or "在这里填入" in key:
        return None
    try:
        temp = float(cfg.get("temperature") or 0.7)
    except Exception:
        temp = 0.7
    return {"baseUrl": base, "apiKey": key, "model": model,
            "temperature": temp,
            "systemPrompt": str(cfg.get("systemPrompt") or "").strip()}


def ai_call_once(cfg, system, user_text, timeout=90, max_tokens=None):
    """同步调一次模型，返回 (ok, content_or_msg, code)。给后台任务复用。"""
    msgs = [{"role": "system", "content": (system or cfg.get("systemPrompt") or DEFAULT_AI_SYSTEM)[:6000]},
            {"role": "user", "content": str(user_text or "")[:6000]}]
    req_body = {"model": cfg["model"], "messages": msgs,
                "temperature": max(0.0, min(2.0, cfg.get("temperature") or 0.7)),
                "stream": False}
    if max_tokens:
        req_body["max_tokens"] = int(max_tokens)
    req = urllib.request.Request(
        cfg["baseUrl"] + "/chat/completions",
        data=json.dumps(req_body).encode("utf-8"),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + cfg["apiKey"]},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        msg0 = ((data.get("choices") or [{}])[0].get("message") or {})
        content = str(msg0.get("content") or "").strip()
        if not content:
            return False, "AI 未返回内容，请稍后再试", "empty_answer"
        return True, content[:8000], ""
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode("utf-8"))
            msg = str(((detail.get("error") or {}).get("message")) or ("接口返回 %d" % e.code))
        except Exception:
            msg = "接口返回 %d" % e.code
        return False, msg.replace(cfg["apiKey"], "***")[:300], "upstream_error"
    except Exception:
        return False, "无法连接 AI 服务，请检查网络与 baseUrl 配置", "network_error"


def _pick_json(text):
    """从模型输出里抠出 JSON 对象（可能带 ``` 或前后说明文字）"""
    s = str(text or "").strip()
    a, b = s.find("{"), s.rfind("}")
    if a >= 0 and b > a:
        try:
            o = json.loads(s[a:b + 1])
            if isinstance(o, dict):
                return o
        except Exception:
            pass
    return None


LISTEN_JOBS = {}
_LISTEN_LOCK = threading.Lock()
LISTEN_SYSTEM = (
    "你是课堂里的 AI 助教，坐在教室后排听老师提问、听学生回答。"
    "先判断这段发言属于哪一类：answer=在回答老师的提问；ask=学生自己在提问；talk=自由讲解，看不出明确问题。"
    "然后按类型给反馈：若是 answer，先用 verdict 一句话判断答得对不对、切不切题，再用 review 写一段自然的点评，"
    "像老师当面说话那样讲透：先说你答对了什么，再把漏掉的关键点、说错的地方逐一讲清楚，"
    "该补的背景知识直接补上（概念、原因、常见误区、例子），最后给一句“如果重讲一遍可以怎么讲”；"
    "若是 ask，summary 直接回答这个问题（陈述句，不要问号、不要复述他的问题），review 评他提问的角度和深度，并把答案讲透；"
    "若是 talk，review 评讲解本身（有没有定义、有没有例子、有没有讲清为什么），并把缺的部分补讲。"
    "只输出 JSON："
    '{"kind":"answer|ask|talk","question":"题目","verdict":"一句话判断",'
    '"review":"一段连贯的点评，__LEN__，不要用编号和小标题，'
    '不要“亮点/建议/首先其次”这类词，要具体到他说了什么、再把知识讲清楚",'
    '"summary":"一句话概括（ask 时这里放答案）",'
    '"suggestions":["可以直接照做的做法，2-3 条，每条不超过 30 字"],'
    '"followup":"一个能继续追问的问题"}。'
    "要求：review 必须是完整通顺的口语化段落，允许有“嗯”“其实”这类语气词；不要写表格或编号；不要复述原话。"
    "注意：题目是老师提的问题，讲解内容是学生的作答——请评价学生的作答本身，不要评价这个问题好不好、"
    "不要说“这是个好问题”，也不要反过来向老师提问。"
)


TERM_FIX = [
    ("fcp", "MCP"), ("mcb", "MCP"), ("mjc", "MCP"), ("ncp", "MCP"), ("mpc", "MCP"),
    ("reg", "RAG"), ("raq", "RAG"), ("gtp", "GPT"), ("abi", "API"), ("apj", "API"),
    ("学习大字", "学习搭子"), ("学习大子", "学习搭子"), ("学习搭字", "学习搭子"),
    ("学系搭子", "学习搭子"), ("过泥合", "过拟合"), ("过拟和", "过拟合"), ("过逆合", "过拟合"),
    ("欠拟和", "欠拟合"), ("欠泥合", "欠拟合"), ("训练级", "训练集"), ("测试级", "测试集"),
    ("验证级", "验证集"), ("提式词", "提示词"), ("神经网落", "神经网络"), ("深度学系", "深度学习"),
    ("机器学系", "机器学习"), ("梯度下将", "梯度下降"), ("大语言模式", "大语言模型"),
]
TERM_CANON = {
    "mcp": "MCP", "rag": "RAG", "llm": "LLM", "gpt": "GPT", "api": "API", "glm": "GLM",
    "nlp": "NLP", "ocr": "OCR", "cnn": "CNN", "rnn": "RNN", "lstm": "LSTM", "gan": "GAN",
    "svm": "SVM", "knn": "KNN", "lora": "LoRA", "rlhf": "RLHF", "sft": "SFT", "aigc": "AIGC",
    "agent": "Agent", "prompt": "Prompt", "token": "Token", "embedding": "Embedding",
    "transformer": "Transformer", "attention": "Attention", "diffusion": "Diffusion",
}


def _fix_terms(s):
    """识别器常把 mcp 听成 fcp：按术语表纠正专有名词，普通词不动"""
    t = str(s or "")
    if not t:
        return t
    t = re.sub(r"\b(?:[A-Za-z]\s+){1,}[A-Za-z]\b", lambda m: m.group(0).replace(" ", ""), t)
    for a, b in TERM_FIX:
        if a in t:
            t = t.replace(a, b)
    def _canon(m):
        w = m.group(0)
        low = w.lower()
        if low in TERM_CANON:
            return TERM_CANON[low]
        return w
    return re.sub(r"[A-Za-z][A-Za-z0-9\-]{1,}", _canon, t)


def _tidy_text(t):
    """识别器常把一句话拆成很多小段、中文之间夹空格，先清理再送模型"""
    s = re.sub(r"\s+", " ", str(t or "")).strip()
    s = re.sub(r"(?<=[\u4e00-\u9fff])\s+(?=[\u4e00-\u9fff])", "", s)
    s = re.sub(r"\s+([，。！？；：、])", r"\1", s)
    # 逐字返回时（“m c p 是 什 么”）空格比字还多：直接全去掉
    toks = s.split(" ")
    if len(toks) >= 4:
        short = sum(1 for x in toks if len(x) <= 1)
        if float(short) / len(toks) > 0.3:
            s = s.replace(" ", "")
    return _fix_terms(s).strip()


LISTEN_SAFE_SYSTEM = (
    "你是中学/大学课堂里的教学助手。请只做中性的课堂学习反馈：判断学生有没有回答问题、"
    "讲清楚了哪些概念、漏了什么，并给一条改进建议。不要评价人、不涉及政治宗教色情暴力等内容，"
    "不引用敏感词，不扩写敏感话题；只输出 JSON："
    '{"kind":"answer","question":"题目","verdict":"一句话判断","review":"一段口语化点评（80-200 字）",'
    '"summary":"一句话概括","suggestions":["可照做的做法 1-2 条"],"followup":"一个追问"}。'
)


def _local_review(module, question, text):
    """模型不可用或内容被拦时的兜底点评：用规则给一段像人说的话，保证课堂不断档"""
    t = str(text or "").strip()
    n = len(t)
    has_def = bool(re.search(r"(是|指|叫做|定义为|指的是)", t))
    has_reason = bool(re.search(r"(因为|原因|由于|导致|所以)", t))
    has_example = bool(re.search(r"(比如|例如|举例|像.*一样)", t))
    parts = []
    if n < 15:
        verdict = "没太听清回答内容"
        parts.append("这段只听到了一点点，助教没法判断你答得对不对。")
    elif has_def and (has_reason or has_example):
        verdict = "答得比较完整"
        parts.append("你先把概念说清楚了，还补上了原因或例子，这是很重要的习惯。")
    elif has_def:
        verdict = "概念说清了，理由还可以再补一句"
        parts.append("你把概念讲明白了，不过“为什么会这样”只带了一句，听的人可能还不够解渴。")
    elif has_reason:
        verdict = "讲清了原因，定义还可以更利落"
        parts.append("你重点讲了原因，思路是对的；如果开头先用一句话把这个概念是什么说定，会更清楚。")
    else:
        verdict = "有点散，缺一句“它是什么”"
        parts.append("你讲了不少细节，但没先给出一个明确的定义，听的人不容易抓住主线。")
    if not has_example:
        parts.append("下次可以加一个具体例子，比如“它在我们做过的哪道题/哪个工具里出现过”，画面感会强很多。")
    else:
        parts.append("例子的用法可以再收一下：说完例子记得回一句“所以它说明的是……”，把例子和结论扣上。")
    if module:
        parts.append("这块属于「%s」，课后可以顺手看一眼这一节的要点清单，把今天漏的那条补上。" % module)
    return {
        "kind": "answer",
        "question": str(question or "")[:200],
        "verdict": verdict,
        "review": "".join(parts)[:1200],
        "summary": ("学生围绕「%s」作了回答。" % (question or "这个问题")) if question else "学生对刚才的问题作了回答。",
        "strengths": [],
        "gaps": [],
        "suggestions": ["先用一句话给出定义或结论。", "再补一条“为什么”。"],
        "followup": "如果让你用一句话重新说一遍，你会怎么说？",
        "raw": "",
        "fallback": True,
    }


def _listen_set(job_id, patch):
    with _LISTEN_LOCK:
        cur = LISTEN_JOBS.get(job_id) or {}
        cur.update(patch)
        LISTEN_JOBS[job_id] = cur
        return cur


EXPAND_SYSTEM = (
    "你是课堂上坐在后排的 AI 助教。用户会给你：老师的问题、学生的作答、以及一段已经写好的点评初稿。"
    "请把这段初稿扩写成可以直接念给学生听的完整讲稿，__LEN__（段落之间用换行分隔）。"
    "要求：保留初稿的判断和态度，不要改成恭维；把知识点讲透——它是什么、为什么会这样、怎么用、常见误区在哪，"
    "并给一个具体、贴近这门课的例子；语气像老师当面说话，允许“嗯”“其实”“你看”这类口语；"
    "不要分点、不要编号、不要小标题、不要“首先/其次/另外”这类书面连接词，不要复述学生原话；"
    "只输出讲稿正文，不要任何前后说明、不要引号包裹。"
)

# 点评长度三档：初稿要求的字数 / 扩写要求 / 初稿低于多少字才值得再花一次调用
LISTEN_LEN = {
    "short": ("250-350 字，1 个自然段", "250-350 字，1 个自然段", 200),
    "mid": ("450-600 字，分 2 个自然段", "500-650 字，分 2 个自然段", 480),
    "long": ("700-900 字，分 3 个自然段", "750-950 字，分 3 个自然段", 650),
}


def _len_spec(rlen):
    return LISTEN_LEN.get(str(rlen or "short").lower(), LISTEN_LEN["short"])


def _listen_system(rlen):
    return LISTEN_SYSTEM.replace("__LEN__", _len_spec(rlen)[0])


def _expand_review(cfg, module, question, text, obj, rlen="short"):
    """把短点评扩写成一段讲透的口语讲稿；short 档不扩写，失败则原样返回初稿。"""
    draft = str(obj.get("review") or "").strip()
    if not draft:
        return draft
    _spec, expand_spec, need = _len_spec(rlen)
    if not need:                  # short：不扩写，直接用它自己写的
        return draft
    if len(draft) >= need:        # 初稿已经够长就不再多花一次调用
        return draft
    user = ("模块：%s\n老师的问题：%s\n学生的作答：\n%s\n\n点评初稿：\n%s"
            % (module or "（未指定）", question or "（未指定）", str(text or "")[:2000], draft))
    try:
        ok, content, _code = ai_call_once(cfg, EXPAND_SYSTEM.replace("__LEN__", expand_spec),
                                          user, timeout=150, max_tokens=2600)
    except Exception:
        return draft
    if not ok or not content:
        return draft
    got = str(content).strip()
    got = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", got).strip()
    got = re.sub(r"[ \t]+\n", "\n", got)
    got = re.sub(r"\n{3,}", "\n\n", got)
    # 扩写结果只要明显比初稿长、且达到最低体量就采纳（模型常卡在目标下限之下，
    # 若死守 need 会把已经更完整的稿子丢掉）
    if len(got) < 150 or len(got) <= len(draft) + 40:
        return draft
    return got[:3000]


OPC_SYSTEM = (
    "你是《人工智能导论》课程 OPC（一人一岗·项目制协作）路演的评审助教。"
    "用户会给你一个小组的名称、任务描述、成员分工、当前阶段与完成度，可能还附一份规则化初评。"
    "请写一段 220–320 字的中文总结性点评，像评委在路演现场当面说话："
    "先用一句话给出整体判断（这个项目能不能落地、完成度在同龄人里处于什么位置），"
    "再指出这个选题真正的价值点，然后点出最大的一个风险（分工、闭环、伦理、可行性里最要命的那个），"
    "最后给出一件“下周就能做”的具体动作。"
    "要求：连贯段落，不分点、不加小标题、不复述原文、不说客套话，"
    "不要出现“亮点/不足/建议/首先其次最后”这类词，也不要编造没给出的数据。"
    "只输出 JSON：{\"review\":\"……\"}"
)


def _opc_prompt(g, local=None):
    """把小组档案 + 规则初评压成给模型看的简报"""
    prog = g.get("progress") or {}
    members = g.get("members") or []
    mem = "；".join(
        "%s（%s）" % (str(m.get("name") or ""), str(m.get("role") or "未分工"))
        for m in members
    ) or "未填写成员"
    lines = [
        "小组名称：%s" % str(g.get("name") or ""),
        "任务描述：%s" % str(g.get("task") or "（空）"),
        "成员分工：%s" % mem,
        "当前阶段：%s，完成度 %s%%" % (str(prog.get("stage") or "未启动"), _to_int(prog.get("percent"), 0, 100)),
    ]
    if prog.get("note"):
        lines.append("阶段说明：%s" % str(prog.get("note"))[:600])
    local = local or {}
    for key, label in (("praise", "规则初评·做得好的地方"),
                       ("criticism", "规则初评·存在的问题"),
                       ("advice", "规则初评·改进建议")):
        vals = local.get(key) or []
        if isinstance(vals, list) and vals:
            lines.append("%s：%s" % (label, "；".join(str(v)[:140] for v in vals[:4])))
    lines.append("请据此写那段总结性点评。")
    return "\n".join(lines)


def _listen_worker(job_id, sid, module, question, text, seconds, rlen="short"):
    """后台跑 AI：结果写回 data.db 的 aiAdvice[sid].listen，前端靠轮询取，不依赖这次 HTTP 连接"""
    cfg = load_ai_config()
    if not cfg:
        _listen_set(job_id, {"status": "error", "msg": "未配置大模型，请在老师电脑的 ai_config.json 里填 key"})
        return
    module = str(module or "")
    question = _tidy_text(question)
    text = _tidy_text(text)
    prompt = ("模块：%s\n题目：%s\n讲解时长：%d 秒\n讲解内容：\n%s"
              % (module, question or "（没给题目：请自己判断这段发言在回答什么问题；如果他自己在提问，就按提问处理）",
                 int(seconds or 0), text[:3000]))
    ok, content, code = ai_call_once(cfg, _listen_system(rlen), prompt, timeout=150, max_tokens=2600)
    if not ok and re.search(r"(敏感|不安全|违规|敏感内容)", str(content)):
        # 内容被上游安全策略拦了：换成中性提示词 + 截短文本再试一次
        safe_prompt = ("模块：%s\n题目：%s\n学生发言（可能含识别噪声）：\n%s"
                       % (module, question or "（未提供）", text[:800]))
        ok, content, code = ai_call_once(cfg, LISTEN_SAFE_SYSTEM, safe_prompt, timeout=60)
    if not ok:
        # 仍然失败：用本地规则给一段点评，课堂不中断（前端会标注“兜底点评”）
        obj = _local_review(module, question, text)
    else:
        obj = _pick_json(content) or {"summary": content, "raw": content}
        if obj.get("review"):
            obj["review"] = _expand_review(cfg, module, question, text, obj, rlen)
    advice = {
        "kind": str(obj.get("kind") or "").lower(),
        "question": str(obj.get("question") or question or "")[:200],
        "verdict": str(obj.get("verdict") or "")[:300],
        "review": str(obj.get("review") or "")[:3000],
        "summary": str(obj.get("summary") or "")[:600],
        "strengths": [str(x)[:200] for x in (obj.get("strengths") or []) if x][:6],
        "gaps": [str(x)[:200] for x in (obj.get("gaps") or []) if x][:6],
        "suggestions": [str(x)[:200] for x in (obj.get("suggestions") or []) if x][:6],
        "followup": str(obj.get("followup") or "")[:300],
        "raw": ("" if (ok and _pick_json(content)) else (str(content)[:800] if ok else "")),
        "fallback": bool(obj.get("fallback")),
    }
    rec = {"id": job_id, "module": module, "question": question, "text": str(text or "")[:3000],
           "seconds": int(seconds or 0), "advice": advice, "status": "done",
           "time": int(time.time() * 1000), "sid": sid or ""}
    # 每一轮课堂问答都留档：老师端和学生端条目都写进 listenLog（教师端可回看，学生端也能找回）
    try:
        with _db_lock:
            db = read_state() or {}
            nm = ""
            if sid:
                for s in (db.get("students") or []):
                    if str(s.get("sid")) == str(sid):
                        nm = str(s.get("name") or "")
                        break
                rec["name"] = nm
            log = db.get("listenLog")
            if not isinstance(log, list):
                log = []
            log.append({"id": job_id, "module": module, "question": question,
                        "text": str(text or "")[:3000], "seconds": int(seconds or 0),
                        "advice": advice, "time": rec["time"], "sid": sid or "", "name": nm})
            db["listenLog"] = log[-200:]
            if sid:
                adv = db.setdefault("aiAdvice", {})
                if not isinstance(adv, dict):
                    adv = {}
                    db["aiAdvice"] = adv
                per = adv.setdefault(sid, {})
                if not isinstance(per, dict):
                    per = {}
                    adv[sid] = per
                per["listen"] = rec
            db.setdefault("meta", {})["updatedAt"] = rec["time"]
            write_state(db)
    except Exception:
        try:
            with open(os.path.join(BASE, "listen-error.log"), "a", encoding="utf-8") as fe:
                fe.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), traceback.format_exc()))
        except Exception:
            pass
    _listen_set(job_id, {"status": "done", "advice": advice, "record": rec})


VOICE_FILE = os.path.join(DATA_DIR, "voice.json")        # 记录克隆出来的音色 id
VOICE_CACHE = os.path.join(DATA_DIR, "_voice_cache")     # 合成结果缓存，同名文本不重复请求
VOICE_MAX_CACHE = 120
VOICE_LOCK = threading.Lock()
VOICE_SYSTEM = "tongtong"                            # 智谱的默认系统音色（彤彤）

# ---- 免费神经音色：edge-tts（微软 Edge 朗读的那套中文音色，接近真人、可调语速语调）----
try:
    import edge_tts as _edge_tts
    EDGE_OK = True
    EDGE_ERR = ""
except Exception as _edge_exc:
    _edge_tts = None
    EDGE_OK = False
    # 保留失败原因，云端部署时可直接在 /api/voice/status 里看到，省得翻日志
    EDGE_ERR = "%s: %s" % (type(_edge_exc).__name__, str(_edge_exc)[:200])

EDGE_DEFAULT = "zh-CN-XiaoxiaoNeural"
EDGE_VOICES = [
    ("zh-CN-XiaoxiaoNeural", "晓晓 · 女声（亲和）"),
    ("zh-CN-XiaoyiNeural", "晓伊 · 女声（活泼）"),
    ("zh-CN-YunxiNeural", "云希 · 男声（青年）"),
    ("zh-CN-YunjianNeural", "云健 · 男声（解说）"),
    ("zh-CN-YunyangNeural", "云扬 · 男声（播报）"),
    ("zh-CN-liaoning-XiaobeiNeural", "晓北 · 女声（东北）"),
    ("zh-CN-shaanxi-XiaoniNeural", "晓妮 · 女声（陕西）"),
]
EDGE_IDS = set(v[0] for v in EDGE_VOICES)

# 智谱自带的系统音色（没有 edge-tts 时用它兜底，需账户有语音资源包）
ZHIPU_VOICES = [
    ("tongtong", "彤彤 · 女声（默认）"),
    ("chuichui", "锤锤 · 女声（活泼）"),
    ("xiaochen", "小陈 · 女声（成熟）"),
    ("jam", "Jam · 男声（英式）"),
    ("kazi", "Kazi · 女声（清亮）"),
    ("douji", "豆几 · 女声（童声）"),
    ("luodo", "洛多 · 男声（浑厚）"),
]
ZHIPU_IDS = set(v[0] for v in ZHIPU_VOICES)


def edge_speech(text, voice=None, rate=0, pitch=0):
    """用 edge-tts 合成 mp3（bytes）。rate/pitch 是百分比/Hz 的整数增量。"""
    import asyncio
    v = voice if voice in EDGE_IDS else EDGE_DEFAULT
    r = "%+d%%" % max(-50, min(100, int(rate or 0)))
    p = "%+dHz" % max(-50, min(50, int(pitch or 0)))

    async def run():
        com = _edge_tts.Communicate(text, v, rate=r, pitch=p)
        buf = bytearray()
        async for ch in com.stream():
            if ch.get("type") == "audio" and ch.get("data"):
                buf.extend(ch["data"])
        return bytes(buf)

    data = asyncio.run(run())
    if len(data) < 800:
        raise RuntimeError("语音合成结果为空")
    return data


def load_voice():
    try:
        with open(VOICE_FILE, encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and d.get("voice"):
            return d
    except Exception:
        pass
    return {}


def save_voice(d):
    try:
        with open(VOICE_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        return True
    except Exception:
        return False


def _zp_headers(cfg):
    return {"Authorization": "Bearer " + cfg["apiKey"]}


def _zp_json(cfg, path, payload, timeout=60):
    """POST 一个 JSON 到智谱开放平台，返回解析后的 dict。"""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(cfg["baseUrl"] + path, data=body, method="POST",
                                 headers=dict(_zp_headers(cfg), **{"Content-Type": "application/json"}))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _zp_upload_voice(cfg, audio, filename="sample.wav"):
    """把示例音频以 multipart 上传，purpose=voice-clone-input，返回 file_id。"""
    boundary = "----aicourse" + uuid.uuid4().hex
    head = (
        "--%s\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nvoice-clone-input\r\n"
        "--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
        "Content-Type: audio/wav\r\n\r\n" % (boundary, boundary, filename)
    ).encode("utf-8")
    tail = ("\r\n--%s--\r\n" % boundary).encode("utf-8")
    data = head + audio + tail
    req = urllib.request.Request(cfg["baseUrl"] + "/files", data=data, method="POST",
                                 headers=dict(_zp_headers(cfg), **{
                                     "Content-Type": "multipart/form-data; boundary=" + boundary}))
    with urllib.request.urlopen(req, timeout=90) as r:
        obj = json.loads(r.read().decode("utf-8"))
    fid = str(obj.get("id") or "")
    if not fid:
        raise RuntimeError("上传音频没有拿到 file_id")
    return fid


def zp_clone(cfg, audio, name):
    """上传示例音频 → 音色复刻 → 返回 {voice, file_id, name}。"""
    fid = _zp_upload_voice(cfg, audio)
    out = _zp_json(cfg, "/voice/clone", {
        "model": "glm-tts-clone",
        "voice_name": name,
        "input": "我是你的课堂助教，接下来用这个音色给你讲。",
        "file_id": fid,
        "request_id": uuid.uuid4().hex,
    }, timeout=120)
    voice = str(out.get("voice") or "")
    if not voice:
        raise RuntimeError("音色复刻没有返回 voice")
    return {"voice": voice, "src": fid, "name": name, "at": int(time.time() * 1000)}


def zp_speech(cfg, text, voice=None):
    """合成一段 wav（bytes）。voice 为空时用系统音色。"""
    payload = {
        "model": "glm-tts",
        "input": text,
        "voice": voice or VOICE_SYSTEM,
        "response_format": "wav",
        "speed": 1.0,
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(cfg["baseUrl"] + "/audio/speech", data=body, method="POST",
                                 headers=dict(_zp_headers(cfg), **{"Content-Type": "application/json"}))
    with urllib.request.urlopen(req, timeout=90) as r:
        return r.read()


def cached_speech(cfg, text, voice):
    """智谱（付费）路径：同一段文字 + 同一音色只合成一次，落盘缓存。"""
    key = hashlib.sha1((str(voice) + "|" + text).encode("utf-8")).hexdigest()[:32]
    path = os.path.join(VOICE_CACHE, key + ".wav")
    try:
        if os.path.exists(path) and os.path.getsize(path) > 1000:
            with open(path, "rb") as f:
                return f.read()
    except Exception:
        pass
    audio = zp_speech(cfg, text, voice)
    _cache_put(path, audio)
    return audio


def _cache_put(path, audio):
    try:
        os.makedirs(VOICE_CACHE, exist_ok=True)
        with VOICE_LOCK:
            files = sorted((os.path.join(VOICE_CACHE, x) for x in os.listdir(VOICE_CACHE)),
                           key=lambda p: os.path.getmtime(p))
            while len(files) >= VOICE_MAX_CACHE:
                try:
                    os.remove(files.pop(0))
                except Exception:
                    break
            with open(path, "wb") as f:
                f.write(audio)
    except Exception:
        pass


def edge_cached(text, voice, rate, pitch):
    """免费路径缓存：音色 + 语速 + 语调 + 文本 决定一份 mp3。"""
    v = voice if voice in EDGE_IDS else EDGE_DEFAULT
    key = hashlib.sha1(("%s|%s|%s|%s" % (v, rate, pitch, text)).encode("utf-8")).hexdigest()[:32]
    path = os.path.join(VOICE_CACHE, key + ".mp3")
    try:
        if os.path.exists(path) and os.path.getsize(path) > 800:
            with open(path, "rb") as f:
                return f.read()
    except Exception:
        pass
    audio = edge_speech(text, v, rate, pitch)
    _cache_put(path, audio)
    return audio


def _b36(n, w):
    s = ""
    if n == 0:
        s = "0"
    while n > 0:
        s = "0123456789abcdefghijklmnopqrstuvwxyz"[n % 36] + s
        n //= 36
    return s.rjust(w, "0")


def make_ck_token(start_at, bucket):
    """签到二维码令牌：与前端 js/data.js 的 makeCheckinToken 同一算法。
    每 30 秒换一个 bucket（防截图转发），末尾校验和防随意拼接。"""
    start_at = int(start_at)
    bucket = int(bucket)
    chk = ((start_at % 99991) * 31 + bucket * 13) % 65536
    return "ck" + _b36(start_at, 8) + _b36(bucket, 2) + format(chk, "04x")


def validate_ck_token(token, st):
    """二维码令牌校验。刷新间隔 qrSec 由教师在签到页自定义（默认 30 秒，10–300），
    与前端 js/data.js 的 makeCheckinToken 同一 bucket 算法，两端读同一份签到状态。"""
    if not token or not token.startswith("ck") or len(token) < 14:
        return False, "二维码无效，请扫老师屏幕上的最新签到码"
    body = token[2:]
    try:
        start_at = int(body[0:8], 36)
        bucket = int(body[8:10], 36)
        chk_s = body[10:14].lower()
    except Exception:
        return False, "二维码无效，请扫老师屏幕上的最新签到码"
    chk = ((start_at % 99991) * 31 + bucket * 13) % 65536
    if format(chk, "04x") != chk_s:
        return False, "二维码无效，请扫老师屏幕上的最新签到码"
    st_start = int(st.get("startAt") or 0)
    if st_start != start_at:
        return False, "签到场次已更新，请扫最新的签到二维码"
    try:
        qr_sec = int(st.get("qrSec") or 30)
    except Exception:
        qr_sec = 30
    qr_sec = max(10, min(300, qr_sec))
    now_ms = int(time.time() * 1000)
    bucket_now = max(0, (now_ms - st_start) // (qr_sec * 1000))
    # 允许客户端时钟略有偏差：当前、前 2 个、后 1 个 bucket 都算有效
    if bucket not in (bucket_now, bucket_now - 1, bucket_now - 2, bucket_now + 1):
        return False, "二维码已过期，请扫老师屏幕上的最新签到码"
    return True, ""


def merge_db(cur, inc):
    """字段级合并：多个学生同时答题时，各自的变化都保留，互不覆盖。"""
    if not cur:
        return inc
    out = dict(cur)
    smap = {str(s.get("sid")): dict(s) for s in (cur.get("students") or []) if s.get("sid")}
    for s in (inc.get("students") or []):
        sid = str(s.get("sid") or "")
        if not sid:
            continue
        if sid not in smap:
            smap[sid] = dict(s)
        else:
            m = dict(smap[sid])
            # 学生资料（姓名/性别/班级/专业）由教师端权威维护：谁的时间戳新听谁的。
            # 学生端镜像里没有 updatedAt 或时间戳更旧，一律不得回写覆盖，
            # 否则教师刚改完专业/班级，会被某个学生端下一次合并改回旧值。
            iu = int(s.get("updatedAt") or 0)
            cu = int(m.get("updatedAt") or 0)
            if iu or cu:
                if iu > cu:
                    smap[sid] = dict(s)
                # iu <= cu：保留服务端已有资料
            else:
                # 兼容旧数据（无时间戳）：仍按字段合并补全
                for k, v in s.items():
                    if v not in (None, "") or k not in m:
                        m[k] = v
                smap[sid] = m
    removed = set()
    for src in (cur.get("meta") or {}, inc.get("meta") or {}):
        for sid in (src.get("removedStudents") or []):
            removed.add(str(sid))

    out["students"] = [s for s in smap.values() if str(s.get("sid")) not in removed]

    pmap = {str(sid): dict(rec) for sid, rec in (cur.get("progress") or {}).items()}
    for sid, rec in (inc.get("progress") or {}).items():
        sid = str(sid)
        if sid not in pmap:
            pmap[sid] = dict(rec)
            continue
        for mid, m in (rec or {}).items():
            om = pmap[sid].get(mid)
            if not om or int((m or {}).get("lastActive") or 0) >= int(om.get("lastActive") or 0):
                pmap[sid][mid] = m
    out["progress"] = {sid: rec for sid, rec in pmap.items() if sid not in removed}

    # 教师端独占写入的键可用 _replaceKeys 声明“整体替换”，防止旧镜像回写覆盖；
    # 学生端只写 checkinRecords（按学号合并，时间新者胜），绝不覆盖教师的状态开关。
    # 提前解析：works 的删除也依赖它（见下）。
    replace_keys = set(inc.get("_replaceKeys") or [])

    for key in ("qa", "works"):
        if key == "works" and "works" in replace_keys:
            # 教师端删除作品：merge 的按 id 合并只增不减，表达不了“少了谁”，
            # 声明 works 整体以教师端为准。学生令牌在 student_scoped 中已被剥掉
            # _replaceKeys（out 只含本人 progress/qa/works 等），无法触发此分支。
            out["works"] = list(inc.get("works") or [])
            continue
        m = {str(x.get("id")): x for x in (cur.get(key) or []) if x.get("id")}
        for x in (inc.get(key) or []):
            if not x.get("id"):
                continue
            oid = str(x["id"])
            old = m.get(oid)
            # works：带 updatedAt 的一方更新才允许覆盖，避免陈旧镜像把评分/批阅冲掉
            if key == "works" and old is not None:
                ou, iu = int(old.get("updatedAt") or 0), int(x.get("updatedAt") or 0)
                if ou and iu <= ou:
                    continue
            m[oid] = x
        out[key] = list(m.values())

    # —— 课堂应用数据（签到 / 随机点名 / OPC 项目展）——
    if "opc" in replace_keys:
        out["opc"] = inc.get("opc") or []
    else:
        omap = {str(g.get("id")): g for g in (cur.get("opc") or []) if g.get("id")}
        for g in (inc.get("opc") or []):
            gid = str(g.get("id") or "")
            if not gid:
                continue
            og = omap.get(gid)
            if not og or int(g.get("updatedAt") or 0) > int(og.get("updatedAt") or 0):
                omap[gid] = g
        out["opc"] = list(omap.values())

    cks = cur.get("checkinState") or {}
    iks = inc.get("checkinState") or {}
    if not cks:
        out["checkinState"] = iks
    elif not iks:
        out["checkinState"] = cks
    else:
        # 谁的 updated 更新听谁的：教师开关签到会刷新 updatedAt，学生镜像永远更旧
        out["checkinState"] = iks if int(iks.get("updatedAt") or 0) >= int(cks.get("updatedAt") or 0) else cks

    rmap = dict(cur.get("checkinRecords") or {})
    for sid, rec in (inc.get("checkinRecords") or {}).items():
        sid = str(sid)
        orec = rmap.get(sid)
        if not orec or int((rec or {}).get("time") or 0) >= int((orec or {}).get("time") or 0):
            nr = dict(rec or {})
            # 客户端回写的副本往往不带 IP，这里保留服务端的 IP，否则代签检测会失效
            if not nr.get("ip") and (orec or {}).get("ip"):
                nr["ip"] = orec["ip"]
            rmap[sid] = nr
    # 会话边界过滤：进行中的签到只认 startAt 之后的记录，已结束的只认 endAt 之后的，
    # 防止客户端旧镜像里上一场签到的记录在合并时“复活”
    _st = out.get("checkinState") or {}
    _boundary = 0
    if _st.get("active"):
        _boundary = int(_st.get("startAt") or 0)
    elif int(_st.get("endAt") or 0):
        _boundary = int(_st.get("endAt") or 0)
    if _boundary:
        rmap = {k: v for k, v in rmap.items() if int((v or {}).get("time") or 0) >= _boundary}
    out["checkinRecords"] = rmap

    hmap = {str(x.get("id")): x for x in (cur.get("checkinHistory") or []) if x.get("id")}
    for x in (inc.get("checkinHistory") or []):
        if x.get("id"):
            hmap[str(x["id"])] = x
    out["checkinHistory"] = list(hmap.values())

    # AI 助教智能体生成的个性化建议（按学生、时间新者胜）
    amap = {str(k): v for k, v in (cur.get("aiAdvice") or {}).items() if isinstance(v, dict)}
    for k, v in (inc.get("aiAdvice") or {}).items():
        if not isinstance(v, dict):
            continue
        k = str(k)
        ov = amap.get(k)
        if not ov or int((v or {}).get("time") or 0) >= int((ov or {}).get("time") or 0):
            merged = dict(v)
            # 讲解点评是服务端单独写的，学生端载荷里可能还没有，别被这次推送抹掉
            if ov and isinstance(ov.get("listen"), dict) and not isinstance(merged.get("listen"), dict):
                merged["listen"] = ov["listen"]
            amap[k] = merged
    out["aiAdvice"] = amap

    if "callLog" in replace_keys:
        out["callLog"] = inc.get("callLog") or []
    else:
        kmap = {str(x.get("sid")) + "@" + str(x.get("time")): x for x in (cur.get("callLog") or [])}
        for x in (inc.get("callLog") or []):
            kmap[str(x.get("sid")) + "@" + str(x.get("time"))] = x
        merged = list(kmap.values())
        merged.sort(key=lambda x: int(x.get("time") or 0))
        out["callLog"] = merged

    # —— 课堂问答记录（老师端语音问答，按 id 合并，教师端声明整体替换）——
    if "listenLog" in replace_keys:
        out["listenLog"] = inc.get("listenLog") or []
    else:
        lmap = {str(x.get("id")): x for x in (cur.get("listenLog") or []) if isinstance(x, dict)}
        for x in (inc.get("listenLog") or []):
            if isinstance(x, dict):
                lmap[str(x.get("id") or x.get("time"))] = x
        lmerged = list(lmap.values())
        lmerged.sort(key=lambda x: int(x.get("time") or 0))
        out["listenLog"] = lmerged[-200:]

    # —— AI 自主问答对话记录（按会话 id 合并，updatedAt 新者胜；教师端声明整体替换）——
    if "chatLog" in replace_keys:
        out["chatLog"] = inc.get("chatLog") or []
    else:
        cmap = {}
        for x in (cur.get("chatLog") or []):
            if isinstance(x, dict):
                cmap[str(x.get("id") or "")] = x
        for x in (inc.get("chatLog") or []):
            if isinstance(x, dict):
                cid = str(x.get("id") or "")
                old = cmap.get(cid)
                if not old or int(x.get("updatedAt") or x.get("time") or 0) >= int(old.get("updatedAt") or old.get("time") or 0):
                    cmap[cid] = x
        cmerged = [v for k, v in cmap.items() if k]
        cmerged.sort(key=lambda x: int(x.get("updatedAt") or x.get("time") or 0))
        out["chatLog"] = cmerged[-300:]

    # —— 教师公告（按 id 合并，updatedAt 新者胜；教师端声明整体替换以支持删除）——
    if "notices" in replace_keys:
        out["notices"] = inc.get("notices") or []
    else:
        nmap = {}
        for n in (cur.get("notices") or []):
            if isinstance(n, dict):
                nmap[str(n.get("id") or "")] = n
        for n in (inc.get("notices") or []):
            if not isinstance(n, dict):
                continue
            nid = str(n.get("id") or "")
            if not nid:
                continue
            old = nmap.get(nid)
            if not old or int(n.get("updatedAt") or n.get("time") or 0) >= int(old.get("updatedAt") or old.get("time") or 0):
                nmap[nid] = n
        nmerged = [v for k, v in nmap.items() if k]
        nmerged.sort(key=lambda x: (0 if x.get("pinned") else 1, -int(x.get("time") or 0)))
        out["notices"] = nmerged[:100]

    # —— 3-2-1 课堂小结 ——
    # 状态与历史归教师端（_replaceKeys 声明整体替换）；学生提交按学号合并，时间新者胜。
    if "inter321State" in replace_keys:
        out["inter321State"] = inc.get("inter321State") or {}
    else:
        out["inter321State"] = cur.get("inter321State") or {}
    ismap = dict(cur.get("inter321") or {})
    for sid, sub in (inc.get("inter321") or {}).items():
        sid = str(sid)
        osub = ismap.get(sid)
        if not osub or int((sub or {}).get("time") or 0) >= int((osub or {}).get("time") or 0):
            ismap[sid] = dict(sub or {})
    out["inter321"] = ismap
    if "inter321History" in replace_keys:
        out["inter321History"] = inc.get("inter321History") or []
    else:
        out["inter321History"] = cur.get("inter321History") or []

    # —— 作品 AI 评分规则（workGradeCfg）：教师端独占，声明 _replaceKeys 时整体替换；
    # 教师未配置/恢复默认时不带该键，服务端一并删除，避免学生镜像回写旧规则。 ——
    if "workGradeCfg" in replace_keys:
        if inc.get("workGradeCfg"):
            out["workGradeCfg"] = inc["workGradeCfg"]
        else:
            out.pop("workGradeCfg", None)

    out.pop("_replaceKeys", None)

    out["meta"] = dict(cur.get("meta") or {})
    inc_meta = inc.get("meta") or {}
    # 合并时只保留少量全局标记（如“名单已导入”），其余以已存数据为准，
    # 否则教师端导入名单后标记会被下一次合并覆盖回“初始示例”
    if inc_meta.get("rosterImported"):
        out["meta"]["rosterImported"] = True
    # 口令只在服务端保存哈希：客户端传来的明文一律丢弃，也绝不回填默认口令
    out["meta"].pop("teacherPass", None)
    if not out["meta"].get("teacherPassHash"):
        out["meta"]["teacherPassHash"] = hash_pass(DEFAULT_TEACHER_PASS)
    out["meta"]["updatedAt"] = max(
        int((cur.get("meta") or {}).get("updatedAt") or 0),
        int(inc_meta.get("updatedAt") or 0))
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = "AICourse/1.0"

    def log_message(self, fmt, *args):
        pass  # 保持控制台干净

    # ---------- 响应工具 ----------
    def _cors_headers(self):
        """分离部署（前端在 Netlify，后端在 Render）时允许跨域调用。
        鉴权走 X-Auth-Token 头而不是 Cookie，所以用 Origin 回显 + 允许该头即可，
        不会因为 Allow-Origin:* 而泄露凭证。"""
        origin = (self.headers.get("Origin") or "").strip()
        allow = ALLOW_ORIGINS
        hit = "*" if allow == "*" else (origin if origin and origin in allow else "")
        if not hit:
            return {}
        return {
            "Access-Control-Allow-Origin": hit if hit != "*" else "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, X-Auth-Token, If-None-Match",
            "Access-Control-Expose-Headers": "ETag, Content-Length",
            "Access-Control-Max-Age": "86400",
            "Vary": "Origin",
        }

    def do_OPTIONS(self):
        hdr = self._cors_headers()
        self.send_response(204)
        self.send_header("Content-Length", "0")
        for k, v in hdr.items():
            self.send_header(k, v)
        self.end_headers()

    def _send(self, code, body, ctype="application/json; charset=utf-8", cache=None, extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if cache:
            # 静态图片/字体：允许浏览器长缓存，第二次进页面不再下载
            self.send_header("Cache-Control", cache)
        else:
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
        for k, v in self._cors_headers().items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def _json(self, obj, code=200, etag=False):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        # /api/db 这类整包响应：内容没变就回 304，前端 2.5–10 秒轮询不再重复下载
        if etag and code == 200:
            try:
                tag = '"%s"' % hashlib.sha1(raw).hexdigest()[:32]
                if (self.headers.get("If-None-Match") or "").strip() == tag:
                    return self._send(304, b"", "application/json; charset=utf-8",
                                      cache="no-store", extra={"ETag": tag})
            except Exception:
                tag = None
        else:
            tag = None
        # 大响应（如 /api/db）启用 gzip：JSON 压缩率通常 3–5 倍，手机流量与加载都受益
        if len(raw) > 2048:
            try:
                if "gzip" in (self.headers.get("Accept-Encoding") or "").lower():
                    gz = gzip.compress(raw, 6)
                    if len(gz) < len(raw):
                        extra = {"Content-Encoding": "gzip", "Vary": "Accept-Encoding"}
                        if tag:
                            extra["ETag"] = tag
                        return self._send(code, gz, "application/json; charset=utf-8", extra=extra)
            except Exception:
                pass
        extra = {"ETag": tag} if tag else None
        return self._send(code, raw, extra=extra)

    def _body_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if not length:
                return {}
            # 公网上传整库 JSON：正常 200 KB 上下，超过 4 MB 基本是恶意或异常载荷
            if length > 4 * 1024 * 1024:
                return {"__too_large__": True}
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return {}

    def _client_ip(self):
        """取真实客户端 IP：走 Cloudflare 隧道时 client_address 恒为 127.0.0.1，
        必须优先读 CF-Connecting-IP / X-Forwarded-For，否则代签检测形同虚设。"""
        for h in ("CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP"):
            try:
                v = self.headers.get(h)
            except Exception:
                v = None
            if v:
                return v.split(",")[0].strip()[:46]
        try:
            return (self.client_address[0] or "")[:46]
        except Exception:
            return ""

    # ---------- GET ----------
    def do_GET(self):
        global _tunnel_url
        # 解码百分号编码（作品集文件名含中文）
        path = unquote(urlparse(self.path).path)
        if path == "/healthz":
            return self._send(200, "ok", "text/plain; charset=utf-8")
        if path == "/api/db":
            # 读侧分档：未登录只给名单投影；学生只给自己那份；教师才拿全量。
            # 之前这里无鉴权返回整库（含全班成绩、作品、问答），公网上一抓就全有了。
            st = read_state()
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess:
                return self._json({"empty": st is None, "db": roster_view(st),
                                   "scope": "roster", "tunnel": _tunnel_url}, etag=True)
            if sess.get("role") == "teacher":
                return self._json({"empty": st is None, "db": public_state(st),
                                   "scope": "teacher", "tunnel": _tunnel_url}, etag=True)
            return self._json({"empty": st is None, "db": student_view(st, sess.get("sid")),
                               "scope": "student", "tunnel": _tunnel_url}, etag=True)
        if path == "/api/backup/list":
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "请先以教师身份登录"}, 401)
            try:
                files = sorted([f for f in os.listdir(BACKUP_DIR) if f.endswith(".db")], reverse=True)
            except Exception:
                files = []
            items = []
            for f in files[:12]:
                try:
                    stt = os.stat(os.path.join(BACKUP_DIR, f))
                    items.append({"name": f, "size": stt.st_size, "time": int(stt.st_mtime * 1000)})
                except Exception:
                    pass
            return self._json({"ok": True, "dir": "backup", "items": items, "total": len(files)})
        if path == "/api/meta":
            st = read_state() or {}
            return self._json({"updatedAt": int((st.get("meta") or {}).get("updatedAt") or 0),
                               "students": len(st.get("students") or []),
                               "tunnel": _tunnel_url})
        if path == "/api/version":
            # 前端用它检测“页面还是旧的”，变了就自动刷新，避免用户看半天缓存里的旧界面
            return self._json({"ok": True, "v": _build_id(), "time": BUILD_TS})
        if path == "/api/classcode":
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "请先以教师身份登录"}, 401)
            db = read_state() or {}
            with _db_lock:
                code = ensure_class_code(db)
                write_state(db)
            return self._json({"ok": True, "code": code})
        if path == "/api/admin/export":
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "请先以教师身份登录"}, 401)
            zp = export_bundle()
            if not zp:
                return self._json({"ok": False, "msg": "导出失败，请检查磁盘空间"}, 500)
            return self._send_file_range(zp, "application/zip",
                                        extra={"Content-Disposition": 'attachment; filename="ai-course-data.zip"'})
        if path == "/api/netinfo":
            ips = lan_ips()
            return self._json({"lan": ips, "port": PORT,
                               "lan_urls": ["http://%s:%d" % (ip, PORT) for ip in ips],
                               "primary": "http://%s:%d" % (ips[0], PORT),
                               "tunnel": _tunnel_url})
        if path == "/api/listen/status":
            sess = get_session(self.headers.get("X-Auth-Token") or "")
            if not sess:
                return self._json({"ok": False, "code": "auth", "msg": "登录已过期"}, 401)
            qs = urlparse(self.path).query
            jid = (parse_qs(qs).get("id") or [""])[0]
            with _LISTEN_LOCK:
                job = dict(LISTEN_JOBS.get(jid) or {})
            if not job:
                # 服务重启过：从数据库里的记录恢复（前端刷新后也能看到上一次的点评）
                try:
                    db = read_state() or {}
                    per = ((db.get("aiAdvice") or {}).get(sess.get("sid")) or {})
                    rec = per.get("listen") or {}
                    if rec and (not jid or rec.get("id") == jid):
                        return self._json({"ok": True, "status": "done", "advice": rec.get("advice") or {},
                                           "record": rec, "from": "db"})
                except Exception:
                    pass
                return self._json({"ok": True, "status": "unknown"})
            out = {"ok": True, "status": job.get("status") or "running"}
            if job.get("advice"):
                out["advice"] = job["advice"]
            if job.get("msg"):
                out["msg"] = job["msg"]
            if job.get("code"):
                out["code"] = job["code"]
            return self._json(out)
        if path == "/api/ai/status":
            cfg = load_ai_config()
            if cfg:
                return self._json({"ok": True, "configured": True, "model": cfg["model"],
                                   "baseUrl": cfg.get("baseUrl") or ""})
            return self._json({"ok": True, "configured": False})
        if path == "/api/ai/config":
            # 教师端读取当前配置（key 打码；?reveal=1 且教师登录时返回明文，供「显示明文」按钮用）
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "需要教师登录"}, 401)
            cfg = load_ai_config()
            key = (cfg or {}).get("apiKey") or ""
            masked = (key[:6] + "****" + key[-4:]) if len(key) > 12 else ("已配置" if key else "")
            qs = parse_qs(urlparse(self.path).query)
            reveal = str((qs.get("reveal") or [""])[0]).lower() in ("1", "true", "yes")
            out = {"ok": True, "configured": bool(cfg), "masked": masked,
                   "keyHint": masked,
                   "baseUrl": (cfg or {}).get("baseUrl") or "",
                   "model": (cfg or {}).get("model") or "",
                   "file": AI_CONFIG_FILE_DATA if os.path.exists(AI_CONFIG_FILE_DATA) else AI_CONFIG_FILE}
            if reveal:
                out["apiKey"] = key
            return self._json(out)
        if path == "/api/voice/status":
            v = load_voice()
            cfg = load_ai_config()
            # 云上没有装 edge-tts 时退到智谱音色：下拉要给智谱的系统音色，不能继续给 edge 的 id，
            # 否则 /api/tts 传过去会报「音色不存在」（智谱错误码 1214），整段点评就没声了。
            if EDGE_OK:
                eng = "edge"
                vlist = [{"id": a, "name": b} for a, b in EDGE_VOICES]
                vdef = EDGE_DEFAULT
            elif cfg:
                eng = "zhipu"
                vlist = [{"id": a, "name": b} for a, b in ZHIPU_VOICES]
                vdef = v.get("voice") or VOICE_SYSTEM
            else:
                eng = ""
                vlist = []
                vdef = ""
            return self._json({"ok": True,
                               "ready": bool(EDGE_OK or cfg),
                               "engine": eng,
                               "clone": v.get("voice") or "",
                               "name": v.get("name") or "",
                               "system": VOICE_SYSTEM,
                               "default": vdef,
                               "voices": vlist,
                               "edgeErr": EDGE_ERR,
                               "py": sys.version.split()[0]})
        if path in ("/", "/index.html"):
            return self._serve_file("index.html")
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        # 静态文件；禁止下载后端文件、数据库、备份、缓存与隧道组件
        rel = path.lstrip("/")
        low = rel.lower()
        # ① 拒绝可疑写法：百分号残留、反斜杠、冒号（NTFS 数据流）、结尾点/空格（Windows 会忽略）
        if ("%" in rel or "\\" in rel or ":" in rel
                or low.endswith(".") or low.endswith(" ")):
            return self._send(403, "forbidden", "text/plain; charset=utf-8")
        parts = [p for p in low.split("/") if p]
        # ② 点开头的文件/目录（.env、.git）一律拒绝
        if any(p.startswith(".") for p in parts):
            return self._send(403, "forbidden", "text/plain; charset=utf-8")
        # ③ 只允许页面/前端资源/作品文件所在的目录；备份与缓存目录整体不可访问
        BLOCK_DIRS = ("backup", "tools", "__pycache__", "_voice_cache", "_tmp",
                      "node_modules", "sessions.json", "voice.json")
        if parts and parts[0] in BLOCK_DIRS:
            return self._send(403, "forbidden", "text/plain; charset=utf-8")
        # ④ 扩展名白名单：.py/.db/.log/.json/.exe 等一律拿不到
        ALLOW_EXT = ("html", "htm", "js", "css", "png", "jpg", "jpeg", "gif", "webp",
                     "svg", "ico", "mp3", "mp4", "wav", "webm", "pdf", "docx", "pptx",
                     "xlsx", "csv", "md", "rtf", "txt", "ttf", "woff", "woff2", "map")
        leaf = parts[-1] if parts else ""
        ext = leaf.rsplit(".", 1)[-1] if "." in leaf else ""
        if ext not in ALLOW_EXT:
            return self._send(403, "forbidden", "text/plain; charset=utf-8")
        if low in ("server.py", "tunnel.py", "start.py", "start_lan.py", "data.db",
                   "tunnel_url.txt", "requirements.txt", "ai_config.json",
                   "ai_config.example.json", "_ai_config_backup.json",
                   "sessions.json", "voice.json") \
                or low.startswith("ai_config") or low.startswith("_ai_config"):
            return self._send(403, "forbidden", "text/plain; charset=utf-8")
        if low == "tools" or low.startswith("tools/") or "/." in ("/" + low):
            return self._send(403, "forbidden", "text/plain; charset=utf-8")
        return self._serve_file(rel)

    def _serve_file(self, rel):
        import mimetypes
        # 代码目录与 DATA_DIR 都可能是资源根（云平台上作品附件落在持久磁盘里）
        roots = [os.path.abspath(BASE)]
        if os.path.abspath(DATA_DIR) != os.path.abspath(BASE):
            roots.append(os.path.abspath(DATA_DIR))
        full = None
        for root in roots:
            cand = os.path.abspath(os.path.join(root, rel))
            # 防目录穿越
            if not cand.startswith(root + os.sep) and cand != root:
                continue
            if os.path.isfile(cand):
                full = cand
                break
        if not full:
            # 全都不存在：若路径合法但缺失，仍然按 404 处理
            probe = os.path.abspath(os.path.join(BASE, rel))
            if not probe.startswith(os.path.abspath(BASE) + os.sep):
                return self._send(403, "forbidden", "text/plain; charset=utf-8")
            return self._send(404, "not found", "text/plain; charset=utf-8")
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        ext = os.path.splitext(full)[1].lower()
        if ext in (".mp4", ".mp3", ".mov", ".webm", ".wav", ".m4a", ".ogg") or os.path.getsize(full) > 4 * 1024 * 1024:
            return self._send_file_range(full, ctype)   # 媒体与大文件：流式 + Range，避免整读内存
        # 图片等可缓存资源：ETag + 长缓存，作品截图第二次打开走 304（0 字节）
        stt = os.stat(full)
        etag = '"%x-%x"' % (int(stt.st_mtime), stt.st_size)
        if (self.headers.get("If-None-Match") or "").strip() == etag:
            return self._send(304, b"", ctype, cache="public, max-age=604800",
                              extra={"ETag": etag})
        cache = "public, max-age=604800" if ext in (
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
            ".ttf", ".woff", ".woff2") else "no-cache"
        try:
            with open(full, "rb") as f:
                data = f.read()
        except Exception:
            return self._send(500, "read error", "text/plain; charset=utf-8")
        self._send(200, data, ctype, cache=cache, extra={"ETag": etag})

    def _send_file_range(self, full, ctype, extra=None):
        """流式发送文件，支持 HTTP Range（视频/音频拖动进度条必需）"""
        size = os.path.getsize(full)
        rng = (self.headers.get("Range") or "").strip()
        start, end = 0, size - 1
        is206 = False
        if rng.startswith("bytes="):
            spec = rng[6:].split(",")[0].strip()
            if "-" in spec:
                a, b = spec.split("-", 1)
                try:
                    if a:
                        start = int(a)
                        if b:
                            end = min(int(b), size - 1)
                    elif b:
                        start = max(0, size - int(b))
                    if 0 <= start <= end < size:
                        is206 = True
                    else:
                        start, end = 0, size - 1
                except ValueError:
                    start, end = 0, size - 1
        length = end - start + 1
        self.send_response(206 if is206 else 200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "public, max-age=604800")
        if is206:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
        if isinstance(extra, dict):
            for k, v in extra.items():
                try:
                    self.send_header(k, v)
                except Exception:
                    pass
        self.end_headers()
        with open(full, "rb") as f:
            f.seek(start)
            remain = length
            while remain > 0:
                chunk = f.read(min(512 * 1024, remain))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    break
                remain -= len(chunk)

    # ---------- POST ----------
    def do_POST(self):
        global _tunnel_url
        path = urlparse(self.path).path
        if path == "/api/classcode":
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "请先以教师身份登录"}, 401)
            body = self._body_json()
            code = re.sub(r"[^0-9A-Za-z]", "", str(body.get("code") or ""))[:12]
            if len(code) < 4:
                return self._json({"ok": False, "msg": "课堂口令至少 4 位（数字或字母）"}, 400)
            with _db_lock:
                db = read_state() or {}
                db.setdefault("meta", {})["classCode"] = code
                write_state(db)
            return self._json({"ok": True, "code": code})
        if path == "/api/ai/config":
            # 教师端把大模型配置写进 ai_config.json（优先写持久目录），部署后无需改代码
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "请先以教师身份登录"}, 401)
            body = self._body_json()
            key = str(body.get("apiKey") or "").strip()
            base = str(body.get("baseUrl") or "").strip().rstrip("/")
            model = str(body.get("model") or "").strip() or "glm-4-flash"
            if not key:
                return self._json({"ok": False, "msg": "请填写 API Key"}, 400)
            if len(key) < 16:
                return self._json({"ok": False, "msg": "API Key 看起来不完整"}, 400)
            cfg = {"enabled": True, "baseUrl": base or "https://open.bigmodel.cn/api/paas/v4",
                   "apiKey": key, "model": model, "temperature": 0.7}
            target = AI_CONFIG_FILE_DATA
            try:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                tmp = target + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(cfg, f, ensure_ascii=False, indent=2)
                os.replace(tmp, target)
            except Exception:
                try:
                    with open(AI_CONFIG_FILE, "w", encoding="utf-8") as f:
                        json.dump(cfg, f, ensure_ascii=False, indent=2)
                    target = AI_CONFIG_FILE
                except Exception as e2:
                    return self._json({"ok": False, "msg": "写入配置失败：%s" % e2}, 500)
            return self._json({"ok": True, "file": target, "model": model,
                               "baseUrl": cfg["baseUrl"], "configured": True})
        if path == "/api/admin/restore":
            """整包恢复：请求体直接是 /api/admin/export 导出的 zip（不再套 JSON/base64）。"""
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "请先以教师身份登录"}, 401)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except Exception:
                length = 0
            if length <= 0:
                return self._json({"ok": False, "msg": "没有收到文件"}, 400)
            if length > 300 * 1024 * 1024:
                return self._json({"ok": False, "msg": "压缩包超过 300MB，请先清理作品附件"}, 413)
            tmp = os.path.join(DATA_DIR, "_upload.zip")
            try:
                remain = length
                with open(tmp, "wb") as f:
                    while remain > 0:
                        chunk = self.rfile.read(min(1024 * 1024, remain))
                        if not chunk:
                            break
                        f.write(chunk)
                        remain -= len(chunk)
                out = restore_bundle(tmp)
            finally:
                try:
                    os.remove(tmp)
                except Exception:
                    pass
            return self._json(out, 200 if out.get("ok") else 400)
        if path == "/api/db":
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess:
                return self._json({"ok": False, "code": "auth",
                                   "msg": "登录已过期或未登录，请刷新页面重新登录"}, 401)
            body = self._body_json()
            if body.get("__too_large__"):
                return self._json({"ok": False, "code": "too_large",
                                   "msg": "提交的数据过大（超过 4 MB），请刷新页面后重试"}, 413)
            state = body.get("db")
            mode = body.get("mode", "merge")
            ts = int(body.get("updatedAt") or now())
            if not isinstance(state, dict):
                return self._json({"ok": False, "error": "invalid db"}, 400)
            if sess.get("role") == "student":
                mode = "merge"      # 学生永远不允许整体替换
            try:
                extract_shots(state, only_owner=None if sess.get("role") == "teacher" else sess.get("sid"))
            except Exception:
                traceback.print_exc()
            with _db_lock:
                current = read_state()
                if sess.get("role") == "student":
                    # 需要对比服务端现值，才能判断“已通过的小组只是改了进度”
                    state = student_scoped(state, sess.get("sid"), current)
                final = state if (mode == "replace" or current is None) else merge_db(current, state)
                # 名单锁定：服务端名单为准，陈旧镜像推上来的学生一律不并入（防止删掉的学生复活）
                if bool(((current or {}).get("meta") or {}).get("rosterLock")):
                    keep_sids = {str(s.get("sid")) for s in ((current or {}).get("students") or []) if s.get("sid")}
                    final["students"] = list((current or {}).get("students") or [])
                    final["progress"] = {k: v for k, v in (final.get("progress") or {}).items()
                                         if str(k) in keep_sids}
                    final.setdefault("meta", {})["rosterLock"] = True
                _rm = set(str(x) for x in ((final.get("meta") or {}).get("removedStudents")
                                           or (current.get("meta") or {}).get("removedStudents") or []))
                if _rm:
                    final["students"] = [s for s in (final.get("students") or [])
                                         if str(s.get("sid")) not in _rm]
                    final["progress"] = {k: v for k, v in (final.get("progress") or {}).items()
                                         if str(k) not in _rm}
                    final.setdefault("meta", {})["removedStudents"] = sorted(_rm)
                if not isinstance(final.get("meta"), dict):
                    final["meta"] = {}
                final["meta"].pop("teacherPass", None)     # 明文口令绝不落库
                if not final["meta"].get("teacherPassHash"):
                    final["meta"]["teacherPassHash"] = hash_pass(DEFAULT_TEACHER_PASS)
                final["meta"]["updatedAt"] = max(ts, int(final["meta"].get("updatedAt") or 0))
                write_state(final)
                result = final
            if body.get("tunnel"):
                _tunnel_url = str(body["tunnel"]).strip()
            return self._json({"ok": True, "updatedAt": result["meta"]["updatedAt"],
                               "db": public_state(result)})
        if path == "/api/upload":
            """作品附件上传：前端以 dataURL 提交（图片先压缩，PDF/Word 原样），
            服务端落盘到 works/_shots/，数据库里只存相对路径 + 显示名/类型。"""
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess:
                return self._json({"ok": False, "code": "auth", "msg": "登录已过期，请刷新后重试"}, 401)
            body = self._body_json()
            data = str(body.get("data") or "")
            shown = str(body.get("name") or "").strip()[:80]
            if not data.startswith("data:"):
                return self._json({"ok": False, "code": "bad_data", "msg": "需要 dataURL 格式的文件"}, 400)
            head, sep, b64 = data.partition(",")
            if not sep or "base64" not in head:
                return self._json({"ok": False, "code": "bad_data", "msg": "仅支持 base64 编码的文件"}, 400)
            mime = head.split(";")[0].split(":", 1)[-1].strip().lower()
            info = UPLOAD_KINDS.get(mime)
            if not info:
                # 老格式（.doc/.ppt/.xls）或浏览器把类型报成 octet-stream 时，按扩展名兜底
                ext_guess = os.path.splitext(shown)[1].lower().lstrip(".")
                info = EXT_KINDS.get(ext_guess)
            if not info:
                hint = ("（收到的是 .%s）" % ext_guess) if ext_guess else ""
                return self._json({"ok": False, "code": "bad_type",
                                   "msg": "这个文件类型不支持%s。可用：图片 png/jpg/webp/gif、PDF、"
                                          "Word（doc/docx）、PPT（ppt/pptx）、Excel（xls/xlsx）" % hint}, 400)
            ext, kind, limit = info
            try:
                raw = base64.b64decode(b64, validate=False)
            except Exception:
                return self._json({"ok": False, "code": "bad_data", "msg": "文件解码失败，请重新选择"}, 400)
            mc = 1024 * 1024
            if len(raw) < 1024:
                return self._json({"ok": False, "code": "too_small", "msg": "文件太小或已损坏"}, 400)
            if len(raw) > limit * mc:
                return self._json({"ok": False, "code": "too_large",
                                   "msg": "文件超过 %dMB，请压缩后再传" % limit}, 400)
            if kind == "image" and not _img_ok(raw):
                return self._json({"ok": False, "code": "bad_image", "msg": "图片不完整，请重新选择"}, 400)
            if kind == "pdf" and not raw.lstrip()[:5].startswith(b"%PDF"):
                return self._json({"ok": False, "code": "bad_file", "msg": "这不像一个完整的 PDF 文件"}, 400)
            if kind in ("docx", "pptx", "xlsx") and raw[:2] != b"PK":
                return self._json({"ok": False, "code": "bad_file", "msg": "这不像一个完整的 Office 文件"}, 400)
            who = re.sub(r"[^0-9A-Za-z]", "", str(sess.get("sid") or "t"))[:14] or "u"
            fname = "%s-%s-%s%s" % (who, time.strftime("%Y%m%d-%H%M%S"), uuid.uuid4().hex[:6], ext)
            folder = os.path.join(BASE, "works", "_shots")
            try:
                os.makedirs(folder, exist_ok=True)
                with open(os.path.join(folder, fname), "wb") as f:
                    f.write(raw)
            except Exception as e:
                return self._json({"ok": False, "code": "write_failed", "msg": "保存失败：%s" % e}, 500)
            return self._json({"ok": True, "url": "works/_shots/" + fname, "size": len(raw),
                               "kind": kind, "name": shown or fname})
        if path == "/api/teacher/login":
            """教师登录：口令只以 PBKDF2 哈希存库，校验在服务端完成"""
            body = self._body_json()
            pw = str(body.get("pass") or "")
            tip = self._client_ip()
            tkey = "t:" + tip
            blocked, _scope, wait = login_blocked(tkey, None, LOGIN_TEACHER_LIMIT)
            if blocked:
                return self._json({"ok": False, "code": "rate_limited", "retry_after": wait,
                                   "msg": "教师口令尝试过于频繁，请等 %d 秒再试" % wait}, 429)
            with _db_lock:
                db = read_state() or {}
                meta = db.get("meta") if isinstance(db.get("meta"), dict) else {}
                stored = meta.get("teacherPassHash")
                plain = meta.get("teacherPass")
                if stored:
                    ok = verify_pass(pw, stored)
                elif plain:                       # 旧版明文：校验通过后立刻迁移成哈希
                    ok = hmac.compare_digest(str(pw), str(plain))
                else:
                    ok = hmac.compare_digest(str(pw), DEFAULT_TEACHER_PASS)
                if not ok:
                    login_fail(tkey)
                    time.sleep(0.4)           # 轻微延时，压制暴力尝试
                    return self._json({"ok": False, "msg": "教师口令错误"}, 403)
                if plain or not stored:
                    db.setdefault("meta", {})
                    db["meta"]["teacherPassHash"] = hash_pass(pw)
                    db["meta"].pop("teacherPass", None)
                    write_state(db)
            login_ok(tkey)
            tok = new_session("teacher")
            return self._json({"ok": True, "token": tok, "role": "teacher", "ttl": SESSION_TTL})
        if path == "/api/student/login":
            """学生登录：学号在名单内 + 课堂口令正确，才发放学生令牌（只能写自己的数据）"""
            body = self._body_json()
            sid = str(body.get("sid") or "").strip()
            code = str(body.get("code") or "").strip()
            if not sid:
                return self._json({"ok": False, "msg": "缺少学号"}, 400)
            ip = self._client_ip()
            blocked, scope, wait = login_blocked(ip, sid)
            if blocked:
                where = "本网络" if scope == "ip" else "该学号"
                return self._json({"ok": False, "code": "rate_limited", "retry_after": wait,
                                   "msg": "登录尝试过于频繁（%s），请等 %d 秒再试" % (where, wait)}, 429)
            db = read_state() or {}
            meta = db.get("meta") if isinstance(db.get("meta"), dict) else {}
            want = str(meta.get("classCode") or "").strip()
            if want and code.lower() != want.lower():
                login_fail(ip, sid)
                time.sleep(0.3)
                return self._json({"ok": False, "code": "class_code",
                                   "msg": "课堂口令不对，请向老师确认（在黑板上或教师端首页）"}, 403)
            hit = [s for s in (db.get("students") or []) if str(s.get("sid")) == sid]
            if not hit:
                login_fail(ip, sid)
                return self._json({"ok": False, "msg": "名单中没有该学号，请让老师先导入名单"}, 403)
            login_ok(ip, sid)
            tok = new_session("student", sid)
            return self._json({"ok": True, "token": tok, "role": "student",
                               "sid": sid, "name": hit[0].get("name") or "", "ttl": SESSION_TTL})
        if path == "/api/backup/now":
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "请先以教师身份登录"}, 401)
            name = backup_once("manual")
            if not name:
                return self._json({"ok": False, "msg": "备份失败，请检查磁盘空间"}, 500)
            return self._json({"ok": True, "file": name})
        if path == "/api/checkin":
            """学生扫码签到：服务端校验令牌、判定迟到并落库，防伪造与旧码转发"""
            body = self._body_json()
            sid = str(body.get("sid") or "").strip()
            name = str(body.get("name") or "").strip()
            token = str(body.get("token") or "").strip()
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "student" or str(sess.get("sid")) != sid:
                return self._json({"ok": False, "msg": "身份校验失败，请重新登录学生端后再签到"}, 401)
            if not sid:
                return self._json({"ok": False, "msg": "缺少学号，请先登录学生端"})
            with _db_lock:
                db = read_state() or {}
                st = db.get("checkinState") or {}
                if not st.get("active"):
                    return self._json({"ok": False, "msg": "签到未开启，请等待老师操作"})
                ok, msg = validate_ck_token(token, st)
                if not ok:
                    return self._json({"ok": False, "msg": msg})
                now_ms = int(time.time() * 1000)
                start_at = int(st.get("startAt") or 0)
                late_min = int(st.get("lateAfterMin") or 5)
                status = "迟到" if now_ms - start_at > late_min * 60000 else "正常"
                recs = db.setdefault("checkinRecords", {})
                prev = recs.get(sid)
                if prev:
                    return self._json({"ok": True, "duplicate": True,
                                       "status": prev.get("status", "正常"),
                                       "msg": "该学号已签到（" + str(prev.get("status", "")) + "），无需重复操作"})
                recs[sid] = {"sid": sid, "name": name or sid, "time": now_ms, "status": status,
                             "ip": self._client_ip()}
                if not isinstance(db.get("meta"), dict):
                    db["meta"] = {}
                db["meta"]["updatedAt"] = now_ms
                write_state(db)
            return self._json({"ok": True, "status": status, "time": now_ms,
                               "msg": "签到成功" if status == "正常" else "签到成功（迟到）"})
        if path == "/api/ai/chat":
            """AI 答疑代理：转发到 OpenAI 兼容接口，密钥只存在服务端，不下发前端"""
            tok = self.headers.get("X-Auth-Token") or ""
            sess = get_session(tok)
            if not sess:
                return self._json({"ok": False, "code": "auth",
                                   "msg": "登录已过期，请刷新页面重新登录后再使用 AI 服务"}, 401)
            if not ai_allowed(tok if tok else self._client_ip()):
                return self._json({"ok": False, "code": "rate_limited",
                                   "msg": "AI 调用有点频繁，请等一分钟再试"}, 429)
            cfg = load_ai_config()
            if not cfg:
                return self._json({"ok": False, "code": "not_configured",
                                   "msg": "未接入大模型：请在老师电脑项目目录 ai_config.json 中配置"})
            body = self._body_json()
            msgs = []
            system = str(body.get("system") or "").strip()
            msgs.append({"role": "system", "content": (system[:4000] or cfg.get("systemPrompt") or DEFAULT_AI_SYSTEM)})
            raw_msgs = body.get("messages")
            if isinstance(raw_msgs, list) and raw_msgs:
                # 智能体模式：前端传入完整对话（含工具调用与执行结果）
                for m in raw_msgs[-24:]:
                    if not isinstance(m, dict):
                        continue
                    r = str(m.get("role") or "user")
                    c = str(m.get("content") or "")[:4000]
                    if r == "tool":
                        tc_id = str(m.get("tool_call_id") or "")
                        if tc_id and c:
                            msgs.append({"role": "tool", "tool_call_id": tc_id, "content": c})
                        continue
                    if r == "assistant":
                        ent = {"role": "assistant", "content": c}
                        tcs = m.get("tool_calls")
                        if isinstance(tcs, list) and tcs:
                            ntcs = []
                            for tc in tcs[:4]:
                                if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                                    ntcs.append({"id": str(tc.get("id") or "")[:64], "type": "function",
                                                 "function": {"name": str(tc["function"].get("name") or "")[:64],
                                                              "arguments": str(tc["function"].get("arguments") or "{}")[:4000]}})
                            if ntcs:
                                ent["tool_calls"] = ntcs
                                ent["content"] = c or ""
                        msgs.append(ent)
                        continue
                    if c and r == "user":
                        msgs.append({"role": "user", "content": c})
            else:
                # 兼容旧协议：question + history
                question = str(body.get("question") or "").strip()
                history = body.get("history") if isinstance(body.get("history"), list) else []
                if not question:
                    return self._json({"ok": False, "code": "bad_request", "msg": "问题不能为空"})
                for h in history[-8:]:
                    if not isinstance(h, dict):
                        continue
                    c = str(h.get("content") or "")[:2000]
                    r = str(h.get("role") or "user")
                    if c and r in ("user", "assistant"):
                        msgs.append({"role": r, "content": c})
                msgs.append({"role": "user", "content": question[:2000]})
            req_body = {"model": cfg["model"], "messages": msgs,
                        "temperature": max(0.0, min(2.0, cfg.get("temperature") or 0.7)),
                        "stream": False}
            tools = body.get("tools")
            if isinstance(tools, list) and tools:
                # 原生 function calling（OpenAI 兼容格式），由模型服务强制结构化
                req_body["tools"] = tools[:8]
            payload = json.dumps(req_body).encode("utf-8")
            req = urllib.request.Request(
                cfg["baseUrl"] + "/chat/completions", data=payload,
                headers={"Content-Type": "application/json",
                         "Authorization": "Bearer " + cfg["apiKey"]},
                method="POST")
            try:
                with urllib.request.urlopen(req, timeout=90) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                msg0 = ((data.get("choices") or [{}])[0].get("message") or {})
                content = str(msg0.get("content") or "").strip()
                tcs = msg0.get("tool_calls")
                if isinstance(tcs, list) and tcs:
                    # 模型请求调用工具：结构化返回给前端执行
                    norm = []
                    for tc in tcs[:4]:
                        fn = tc.get("function") or {}
                        norm.append({"id": str(tc.get("id") or "call_%d" % int(time.time() * 1000)),
                                     "name": str(fn.get("name") or "")[:64],
                                     "args": str(fn.get("arguments") or "{}")[:4000]})
                    return self._json({"ok": True, "tool_calls": norm, "content": content[:2000],
                                       "model": str(data.get("model") or cfg["model"])})
                if not content:
                    return self._json({"ok": False, "code": "empty_answer", "msg": "AI 未返回内容，请稍后再试"})
                return self._json({"ok": True, "answer": content[:4000], "model": str(data.get("model") or cfg["model"])})
            except urllib.error.HTTPError as e:
                try:
                    detail = json.loads(e.read().decode("utf-8"))
                    msg = str(((detail.get("error") or {}).get("message")) or ("接口返回 %d" % e.code))
                except Exception:
                    msg = "接口返回 %d" % e.code
                msg = msg.replace(cfg["apiKey"], "***")[:300]
                return self._json({"ok": False, "code": "upstream_error", "msg": msg})
            except Exception:
                return self._json({"ok": False, "code": "network_error",
                                   "msg": "无法连接 AI 服务，请检查网络与 baseUrl 配置"})
        if path == "/api/opc/review":
            """OPC 小组的总结性 AI 点评：真调大模型，结果写回 data.db 的 opc[i].aiReview"""
            tok = self.headers.get("X-Auth-Token") or ""
            sess = get_session(tok)
            if not sess:
                return self._json({"ok": False, "code": "auth", "msg": "登录已过期，请刷新页面重新登录"}, 401)
            if not ai_allowed("opc:" + (tok or self._client_ip())):
                return self._json({"ok": False, "code": "rate_limited",
                                   "msg": "AI 调用有点频繁，请等一分钟再试"}, 429)
            cfg = load_ai_config()
            if not cfg:
                return self._json({"ok": False, "code": "not_configured",
                                   "msg": "未接入大模型：请在老师电脑项目目录 ai_config.json 中配置"})
            body = self._body_json()
            gid = str(body.get("id") or "").strip()[:40]
            if not gid:
                return self._json({"ok": False, "code": "bad_request", "msg": "缺少小组 id"})
            st = read_state() or {}
            target = None
            for gg in (st.get("opc") or []):
                if isinstance(gg, dict) and str(gg.get("id")) == gid:
                    target = gg
                    break
            if target is None:
                return self._json({"ok": False, "code": "not_found", "msg": "找不到这个小组"}, 404)
            if sess.get("role") != "teacher":
                mine = set(str(m.get("sid")) for m in (target.get("members") or []))
                if str(sess.get("sid")) not in mine:
                    return self._json({"ok": False, "code": "forbidden", "msg": "只能点评自己参与的小组"}, 403)
            prompt = _opc_prompt(target, body.get("local") or {})
            ok, content, code = ai_call_once(cfg, OPC_SYSTEM, prompt, timeout=90, max_tokens=900)
            if not ok:
                return self._json({"ok": False, "code": code or "upstream_error",
                                   "msg": "点评生成失败：" + str(content or "")[:200]})
            obj = _pick_json(content) or {}
            review = str(obj.get("review") or content or "").strip()
            review = _tidy_text(review)[:1600]
            # 太短就追一次：把初稿丢回去让它扩写到 250 字左右
            if 0 < len(review) < 150:
                more = (prompt + "\n\n你刚才给出的初稿是：\n" + review +
                        "\n\n这段只有 " + str(len(review)) + " 字，太短了。请重写成 250–300 字的连贯段落："
                        "把「现在最大的问题」「这个选题为什么值得做」「下周就能做的一件具体动作」都讲透，"
                        "仍然不分点、不列清单，只输出 {\"review\":\"…\"}。")
                ok2, content2, _c2 = ai_call_once(cfg, OPC_SYSTEM, more, timeout=90, max_tokens=900)
                if ok2:
                    obj2 = _pick_json(content2) or {}
                    r2 = _tidy_text(str(obj2.get("review") or content2 or "").strip())[:1600]
                    if len(r2) > len(review):
                        review = r2
            if len(review) < 60:
                return self._json({"ok": False, "code": "short_review",
                                   "msg": "这次生成的内容太短，请再点一次"})
            rec = {"text": review, "model": str(cfg.get("model") or ""), "time": int(time.time() * 1000)}
            with _db_lock:
                st2 = read_state() or {}
                for gg in (st2.get("opc") or []):
                    if isinstance(gg, dict) and str(gg.get("id")) == gid:
                        gg["aiReview"] = rec
                        gg["updatedAt"] = rec["time"]
                        break
                write_state(st2)
            return self._json({"ok": True, "review": review, "time": rec["time"], "model": rec["model"]})

        if path == "/api/listen":
            """讲解点评：先落库再后台跑 AI，结果写回 data.db，前端轮询取走。
            好处是连接断了/页面刷新了也不丢，多人同时讲也不会把 HTTP 超时耗光。"""
            tok = self.headers.get("X-Auth-Token") or ""
            sess = get_session(tok)
            if not sess:
                return self._json({"ok": False, "code": "auth", "msg": "登录已过期，请刷新页面重新登录"}, 401)
            if not ai_allowed(tok if tok else self._client_ip()):
                return self._json({"ok": False, "code": "rate_limited",
                                   "msg": "AI 调用有点频繁，请等一分钟再试"}, 429)
            cfg = load_ai_config()
            if not cfg:
                return self._json({"ok": False, "code": "not_configured",
                                   "msg": "未接入大模型：请在老师电脑项目目录 ai_config.json 中配置"})
            body = self._body_json()
            text = str(body.get("text") or "").strip()
            if len(text) < 8:
                return self._json({"ok": False, "code": "too_short", "msg": "内容太短，再讲两句"})
            jid = str(body.get("id") or "").strip()[:40] or secrets.token_hex(6)
            module = str(body.get("module") or "")[:60]
            question = str(body.get("question") or "")[:200]
            rlen = str(body.get("len") or "short").strip().lower()
            if rlen not in ("short", "mid", "long"):
                rlen = "short"
            try:
                seconds = int(body.get("seconds") or 0)
            except Exception:
                seconds = 0
            # 谁在回答：学生自己登录时就是他自己；老师端由面板指定（点名后选人），
            # 不指定则记成“课堂实录”，不会硬塞给某个人。
            who = sess.get("sid") or ""
            who_name = ""
            pick = str(body.get("studentSid") or "").strip()[:32]
            if not who and pick and sess.get("role") == "teacher":
                try:
                    st = read_state() or {}
                    for s in (st.get("students") or []):
                        if str(s.get("sid")) == pick:
                            who = pick
                            who_name = str(s.get("name") or "")
                            break
                except Exception:
                    pass
            _listen_set(jid, {"status": "running", "sid": who, "time": int(time.time() * 1000)})
            th = threading.Thread(target=_listen_worker,
                                  args=(jid, who, module, question, text, seconds, rlen))
            th.daemon = True
            th.start()
            return self._json({"ok": True, "id": jid, "status": "running", "sid": who, "name": who_name})
        if path == "/api/voice/clone":
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "请先以教师身份登录"}, 401)
            cfg = load_ai_config()
            if EDGE_OK:
                return self._json({"ok": False, "code": "no_clone",
                                   "msg": "当前用的是免费的通用音色（edge-tts），它不支持复刻个人声线"}, 400)
            if not cfg:
                return self._json({"ok": False, "code": "not_configured", "msg": "还没配置 ai_config.json，无法复刻音色"}, 400)
            body = self._body_json()
            raw = str(body.get("audio") or "")
            if "," in raw[:80]:
                raw = raw.split(",", 1)[1]
            try:
                audio = base64.b64decode(raw)
            except Exception:
                return self._json({"ok": False, "msg": "录音数据不完整，请重新录一次"}, 400)
            if len(audio) < 8000:
                return self._json({"ok": False, "msg": "录音太短了，至少说 5 秒"}, 400)
            if len(audio) > 10 * 1024 * 1024:
                return self._json({"ok": False, "msg": "录音超过 10MB，请控制在 30 秒内"}, 400)
            name = str(body.get("name") or "").strip()[:40] or ("teacher_" + _b36(int(time.time()), 6))
            try:
                info = zp_clone(cfg, audio, name)
            except urllib.error.HTTPError as e:
                try:
                    msg = e.read().decode("utf-8", "ignore")[:300]
                except Exception:
                    msg = ""
                return self._json({"ok": False, "msg": "音色复刻失败：" + (msg or ("HTTP %d" % e.code))}, 502)
            except Exception as e:
                return self._json({"ok": False, "msg": "音色复刻失败：" + str(e)[:200]}, 502)
            save_voice(info)
            return self._json({"ok": True, "voice": info["voice"], "name": info["name"],
                               "msg": "音色已保存，之后助教就用这个声音说话"})
        if path == "/api/voice/clear":
            sess = get_session(self.headers.get("X-Auth-Token"))
            if not sess or sess.get("role") != "teacher":
                return self._json({"ok": False, "code": "auth", "msg": "请先以教师身份登录"}, 401)
            save_voice({})
            return self._json({"ok": True, "msg": "已恢复默认音色"})
        if path == "/api/tts":
            tok = self.headers.get("X-Auth-Token") or ""
            if not get_session(tok):
                return self._json({"ok": False, "code": "auth", "msg": "请先登录"}, 401)
            if not ai_allowed("tts:" + (tok or self._client_ip())):
                return self._json({"ok": False, "code": "rate_limited", "msg": "播报太频繁了，等几秒再试"}, 429)
            cfg = load_ai_config()
            if not EDGE_OK and not cfg:
                return self._json({"ok": False, "code": "not_configured", "msg": "没有可用的语音引擎"}, 400)
            body = self._body_json()
            text = str(body.get("text") or "").strip()[:1024]
            if not text:
                return self._json({"ok": False, "msg": "要念的文字是空的"}, 400)
            if EDGE_OK:
                voice = str(body.get("voice") or "").strip()[:80] or EDGE_DEFAULT
                try:
                    rate = int(body.get("rate") or 0)
                except Exception:
                    rate = 0
                try:
                    pitch = int(body.get("pitch") or 0)
                except Exception:
                    pitch = 0
                try:
                    audio = edge_cached(text, voice, rate, pitch)
                except Exception as e:
                    return self._json({"ok": False, "msg": "语音合成失败：" + str(e)[:160]}, 502)
                return self._send(200, audio, "audio/mpeg")
            voice = str(body.get("voice") or "").strip()[:80] or (load_voice().get("voice") or "")
            if voice not in ZHIPU_IDS:
                # 前端可能还带着 edge 的音色 id（例如部署前存进 localStorage 的配置），
                # 智谱不认识就会回 1214「音色不存在」，这里统一换成可用的系统音色。
                voice = load_voice().get("voice") or VOICE_SYSTEM
            try:
                audio = cached_speech(cfg, text, voice)
            except urllib.error.HTTPError as e:
                try:
                    msg = e.read().decode("utf-8", "ignore")[:300]
                except Exception:
                    msg = ""
                return self._json({"ok": False, "msg": "语音合成失败：" + (msg or ("HTTP %d" % e.code))}, 502)
            except Exception as e:
                return self._json({"ok": False, "msg": "语音合成失败：" + str(e)[:200]}, 502)
            return self._send(200, audio, "audio/wav")
        if path == "/api/tunnel/register":
            body = self._body_json()
            url = (body.get("url") or "").strip()
            if url:
                _tunnel_url = url
                try:
                    with open(TUNNEL_FILE, "w", encoding="utf-8") as f:
                        f.write(url)
                except Exception:
                    pass
            return self._json({"ok": True, "url": url})
        return self._send(404, "not found", "text/plain; charset=utf-8")


def migrate_pass():
    """旧版本把教师口令明文存在 meta.teacherPass：升级时自动转成哈希并删除明文。"""
    try:
        with _db_lock:
            db = read_state()
            if not isinstance(db, dict):
                return
            meta = db.get("meta") if isinstance(db.get("meta"), dict) else {}
            plain = meta.get("teacherPass")
            if plain:
                meta["teacherPassHash"] = hash_pass(plain)
                meta.pop("teacherPass", None)
                db["meta"] = meta
                write_state(db)
    except Exception:
        pass


def migrate_shots():
    """启动时把库里残留的 works[].shot dataURL 落盘（顺手清掉被截断的坏图）。"""
    try:
        with _db_lock:
            db = read_state()
            if not isinstance(db, dict):
                return
            moved, broken = extract_shots(db)
            if moved or broken:
                write_state(db)
                print("  作品截图外置: 迁移 %d 张，清理坏图 %d 张" % (moved, broken))
    except Exception:
        traceback.print_exc()


def main():
    init_db()
    migrate_pass()
    migrate_shots()
    n = load_sessions()
    backup_once("start")
    with _db_lock:
        _db = read_state() or {}
        code = ensure_class_code(_db)
        write_state(_db)
    threading.Thread(target=backup_loop, daemon=True).start()
    load_tunnel_url()
    ips = lan_ips()
    print("=" * 62)
    print("  人工智能导论「学—练—评—诊」教学支持系统 · 服务端已启动（局域网模式）")
    print("  本机访问:     http://localhost:%d" % PORT)
    print("  局域网访问:   " + "  或  ".join("http://%s:%d" % (ip, PORT) for ip in ips[:3]))
    print("                （学生手机连同一 WiFi；首次运行防火墙弹窗请点「允许」）")
    print("  教师端:       http://%s:%d/teacher.html" % (ips[0], PORT)) if ips else print("  教师端:       http://localhost:%d/teacher.html" % PORT)
    print("  课堂口令:     %s   （学生登录要填；教师端首页可查看与修改）" % code)
    print("  数据目录:     %s" % DATA_DIR)
    print("  数据文件:     %s" % DB)
    print("  会话恢复:     %d 个（重启不掉线）" % n)
    print("  可选公网:     python start.py --tunnel（一般课堂教学用不到）")
    print("=" * 62)
    # 默认 TCP 等待队列只有 5：全班几十台手机同时打开页面、浏览器并行下载
    # 十几个 js/css 时会出现 "ERR_CONNECTION_REFUSED"，页面缺样式或某个 js 直接失败。
    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer.daemon_threads = True
    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
        httpd.shutdown()


if __name__ == "__main__":
    main()
