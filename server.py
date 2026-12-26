#!/usr/bin/env python3
"""Masr social/video server: stdlib-only, SQLite, token auth.
Real multi-user backend for Tawassul Masr + Video Masr.
Run: python3 server.py  (PORT env, default 8080; DATA_DIR env)
"""
import os, json, sqlite3, hashlib, hmac, secrets, time, re, mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", os.path.join(ROOT, "data"))
UPLOADS = os.path.join(DATA, "uploads")
os.makedirs(UPLOADS, exist_ok=True)
DB = os.path.join(DATA, "masr.db")
MAX_UPLOAD = int(os.environ.get("MAX_UPLOAD_MB", "200")) * 1024 * 1024

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON"); return c

def init():
    c = db(); c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL, pass_hash TEXT NOT NULL, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, text TEXT NOT NULL,
      media TEXT, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY, post_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
      text TEXT NOT NULL, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS likes(post_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(post_id,user_id));
    CREATE TABLE IF NOT EXISTS follows(follower INTEGER NOT NULL, followed INTEGER NOT NULL, PRIMARY KEY(follower,followed));
    CREATE TABLE IF NOT EXISTS videos(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, title TEXT NOT NULL,
      file TEXT, created INTEGER NOT NULL, views INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS subs(subscriber INTEGER NOT NULL, channel INTEGER NOT NULL, PRIMARY KEY(subscriber,channel));
    CREATE TABLE IF NOT EXISTS vcomments(id INTEGER PRIMARY KEY, video_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
      text TEXT NOT NULL, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS lives(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, title TEXT NOT NULL,
      stream_key TEXT NOT NULL, live INTEGER DEFAULT 1, created INTEGER NOT NULL, ended INTEGER);
    CREATE TABLE IF NOT EXISTS live_chat(id INTEGER PRIMARY KEY, live_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
      text TEXT NOT NULL, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, sender INTEGER NOT NULL, receiver INTEGER NOT NULL,
      text TEXT NOT NULL, created INTEGER NOT NULL);
    """); c.commit(); c.close()

def pw_hash(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
    return f"{salt}${h}"

def pw_ok(pw, stored):
    try: return hmac.compare_digest(pw_hash(pw, stored.split("$")[0]), stored)
    except Exception: return False

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Content-Length",str(len(b))); self.send_header("Access-Control-Allow-Origin","*")
        self.send_header("Access-Control-Allow-Headers","Authorization,Content-Type")
        self.end_headers(); self.wfile.write(b)
    def do_OPTIONS(self): self.send_json({})
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_UPLOAD: raise ValueError("too large")
        return self.rfile.read(n) if n else b""
    def jbody(self):
        try: return json.loads(self.body() or b"{}")
        except Exception: return {}
    def user(self):
        a = self.headers.get("Authorization","")
        if not a.startswith("Bearer "): return None
        th = hashlib.sha256(a[7:].encode()).hexdigest()
        c=db(); r=c.execute("SELECT u.* FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.hash=?",(th,)).fetchone(); c.close()
        return dict(r) if r else None
    def need(self):
        u=self.user()
        if not u: self.send_json({"error":"login required"},401)
        return u

    def do_GET(self):
        p=urlparse(self.path); path=p.path; q=parse_qs(p.query)
        try:
            if path in ("/","/index.html"): return self.static("index.html")
            if path=="/health": return self.send_json({"ok":True,"service":"masr-server","time":int(time.time())})
            if path.startswith("/uploads/"): return self.upload_file(unquote(path[9:]))
            c=db()
            if path=="/api/feed":
                rows=c.execute("""SELECT p.id,p.text,p.media,p.created,u.id user_id,u.username,u.display_name,
                  (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) likes,
                  (SELECT COUNT(*) FROM comments cm WHERE cm.post_id=p.id) comments
                  FROM posts p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC LIMIT 100""").fetchall()
                return self.send_json({"posts":[dict(r) for r in rows]})
            if path=="/api/users":
                rows=c.execute("SELECT id,username,display_name FROM users ORDER BY id").fetchall()
                return self.send_json({"users":[dict(r) for r in rows]})
            m=re.match(r"^/api/posts/(\d+)/comments$",path)
            if m:
                rows=c.execute("""SELECT cm.id,cm.text,cm.created,u.username,u.display_name FROM comments cm
                  JOIN users u ON u.id=cm.user_id WHERE cm.post_id=? ORDER BY cm.id""",(m.group(1),)).fetchall()
                return self.send_json({"comments":[dict(r) for r in rows]})
            if path=="/api/videos":
                rows=c.execute("""SELECT v.id,v.title,v.file,v.created,v.views,u.id channel_id,u.username,u.display_name
                  FROM videos v JOIN users u ON u.id=v.user_id ORDER BY v.id DESC LIMIT 100""").fetchall()
                return self.send_json({"videos":[dict(r) for r in rows]})
            m=re.match(r"^/api/videos/(\d+)/comments$",path)
            if m:
                rows=c.execute("""SELECT cm.id,cm.text,cm.created,u.username,u.display_name FROM vcomments cm
                  JOIN users u ON u.id=cm.user_id WHERE cm.video_id=? ORDER BY cm.id""",(m.group(1),)).fetchall()
                return self.send_json({"comments":[dict(r) for r in rows]})
            if path=="/api/live":
                rows=c.execute("""SELECT l.id,l.title,l.created,u.id channel_id,u.username,u.display_name FROM lives l
                  JOIN users u ON u.id=l.user_id WHERE l.live=1 ORDER BY l.id DESC""").fetchall()
                return self.send_json({"lives":[dict(r) for r in rows]})
            m=re.match(r"^/api/live/(\d+)/chat$",path)
            if m:
                after=int(q.get("after",["0"])[0])
                rows=c.execute("""SELECT cm.id,cm.text,cm.created,u.username,u.display_name FROM live_chat cm
                  JOIN users u ON u.id=cm.user_id WHERE cm.live_id=? AND cm.id>? ORDER BY cm.id""",(m.group(1),after)).fetchall()
                return self.send_json({"chat":[dict(r) for r in rows]})
            if path=="/api/me":
                u=self.need()
                if u: return self.send_json({"id":u["id"],"username":u["username"],"display_name":u["display_name"]})
                return
            if path=="/api/messages":
                u=self.need()
                if not u: return
                other=int(q.get("with",["0"])[0])
                rows=c.execute("""SELECT m.id,m.text,m.created,m.sender,u.username FROM messages m JOIN users u ON u.id=m.sender
                  WHERE (m.sender=? AND m.receiver=?) OR (m.sender=? AND m.receiver=?) ORDER BY m.id""",
                  (u["id"],other,other,u["id"])).fetchall()
                return self.send_json({"messages":[dict(r) for r in rows]})
            if path=="/api/notifications":
                u=self.need()
                if not u: return
                rows=c.execute("""SELECT * FROM (
                  SELECT 'video' kind,v.id ref,v.title text,v.created created,u.display_name FROM videos v
                  JOIN users u ON u.id=v.user_id JOIN subs s ON s.channel=v.user_id WHERE s.subscriber=?
                  UNION ALL SELECT 'post',p.id,p.text,p.created,u.display_name FROM posts p
                  JOIN users u ON u.id=p.user_id JOIN follows f ON f.followed=p.user_id WHERE f.follower=?
                  ) ORDER BY created DESC LIMIT 50""",(u["id"],u["id"])).fetchall()
                return self.send_json({"notifications":[dict(r) for r in rows]})
            self.send_json({"error":"not found"},404)
        except Exception as e: self.send_json({"error":str(e)},500)
        finally:
            try: c.close()
            except Exception: pass

    def do_POST(self):
        path=urlparse(self.path).path
        try:
            if path in ("/api/register","/api/login"):
                d=self.jbody(); un=str(d.get("username","")).strip().lower(); pw=str(d.get("password",""))
                if not re.fullmatch(r"[a-z0-9_]{3,30}",un) or len(pw)<6:
                    return self.send_json({"error":"username 3-30 latin/digits, password 6+"},400)
                c=db()
                if path=="/api/register":
                    name=str(d.get("display_name") or un).strip()[:60]
                    try:
                        cur=c.execute("INSERT INTO users(username,display_name,pass_hash,created) VALUES(?,?,?,?)",
                                      (un,name,pw_hash(pw),int(time.time()))); c.commit(); uid=cur.lastrowid
                    except sqlite3.IntegrityError: return self.send_json({"error":"username taken"},409)
                else:
                    r=c.execute("SELECT * FROM users WHERE username=?",(un,)).fetchone()
                    if not r or not pw_ok(pw,r["pass_hash"]): return self.send_json({"error":"bad login"},401)
                    uid=r["id"]; name=r["display_name"]
                tok=secrets.token_urlsafe(32)
                c.execute("INSERT INTO tokens VALUES(?,?,?)",(hashlib.sha256(tok.encode()).hexdigest(),uid,int(time.time())))
                c.commit(); c.close()
                return self.send_json({"token":tok,"id":uid,"username":un,"display_name":name})
            u=self.need()
            if not u: return
            c=db(); now=int(time.time())
            if path=="/api/posts":
                d=self.jbody(); text=str(d.get("text","")).strip()
                if not text: return self.send_json({"error":"empty"},400)
                cur=c.execute("INSERT INTO posts(user_id,text,media,created) VALUES(?,?,?,?)",(u["id"],text,d.get("media"),now))
            elif re.match(r"^/api/posts/\d+/comments$",path):
                pid=int(path.split("/")[3]); d=self.jbody()
                cur=c.execute("INSERT INTO comments(post_id,user_id,text,created) VALUES(?,?,?,?)",(pid,u["id"],str(d.get("text",""))[:1000],now))
            elif re.match(r"^/api/posts/\d+/like$",path):
                pid=int(path.split("/")[3]); self.body()
                cur=c.execute("INSERT OR IGNORE INTO likes VALUES(?,?)",(pid,u["id"]))
            elif re.match(r"^/api/follow/\d+$",path):
                fid=int(path.split("/")[3]); self.body()
                if fid==u["id"]: return self.send_json({"error":"self"},400)
                cur=c.execute("INSERT OR IGNORE INTO follows VALUES(?,?)",(u["id"],fid))
            elif re.match(r"^/api/subscribe/\d+$",path):
                fid=int(path.split("/")[3]); self.body()
                if fid==u["id"]: return self.send_json({"error":"self"},400)
                cur=c.execute("INSERT OR IGNORE INTO subs VALUES(?,?)",(u["id"],fid))
            elif path=="/api/videos":
                d=self.jbody(); title=str(d.get("title","")).strip()
                if not title: return self.send_json({"error":"title"},400)
                cur=c.execute("INSERT INTO videos(user_id,title,file,created) VALUES(?,?,?,?)",(u["id"],title,d.get("file"),now))
            elif re.match(r"^/api/videos/\d+/comments$",path):
                vid=int(path.split("/")[3]); d=self.jbody()
                cur=c.execute("INSERT INTO vcomments(video_id,user_id,text,created) VALUES(?,?,?,?)",(vid,u["id"],str(d.get("text",""))[:1000],now))
            elif re.match(r"^/api/videos/\d+/view$",path):
                vid=int(path.split("/")[3]); self.body()
                cur=c.execute("UPDATE videos SET views=views+1 WHERE id=?",(vid,))
            elif path=="/api/live/start":
                d=self.jbody(); key=secrets.token_urlsafe(18)
                cur=c.execute("INSERT INTO lives(user_id,title,stream_key,created) VALUES(?,?,?,?)",
                              (u["id"],str(d.get("title") or "بث مباشر")[:120],key,now))
                c.commit(); lid=cur.lastrowid; c.close()
                return self.send_json({"id":lid,"stream_key":key,
                    "note":"RTMP ingest needs a media server (e.g. MediaMTX) in front; chat/metadata are live here."})
            elif re.match(r"^/api/live/\d+/chat$",path):
                lid=int(path.split("/")[3]); d=self.jbody()
                cur=c.execute("INSERT INTO live_chat(live_id,user_id,text,created) VALUES(?,?,?,?)",(lid,u["id"],str(d.get("text",""))[:500],now))
            elif re.match(r"^/api/live/\d+/end$",path):
                lid=int(path.split("/")[3]); self.body()
                cur=c.execute("UPDATE lives SET live=0,ended=? WHERE id=? AND user_id=?",(now,lid,u["id"]))
            elif path=="/api/messages":
                d=self.jbody()
                cur=c.execute("INSERT INTO messages(sender,receiver,text,created) VALUES(?,?,?,?)",
                              (u["id"],int(d.get("to",0)),str(d.get("text",""))[:2000],now))
            elif path=="/api/upload":
                # raw-body upload: ?name=file.mp4  (simple, resumable uploads are a scale-up item)
                q=parse_qs(urlparse(self.path).query); name=os.path.basename(q.get("name",["file.bin"])[0])
                name=re.sub(r"[^A-Za-z0-9._-]","_",name); data=self.body()
                if not data: return self.send_json({"error":"empty"},400)
                fn=f"{u['id']}_{now}_{secrets.token_hex(4)}_{name}"
                open(os.path.join(UPLOADS,fn),"wb").write(data)
                return self.send_json({"file":f"/uploads/{fn}","bytes":len(data)})
            else:
                return self.send_json({"error":"not found"},404)
            c.commit(); rid=cur.lastrowid; c.close()
            return self.send_json({"ok":True,"id":rid})
        except Exception as e: self.send_json({"error":str(e)},500)

    def static(self,name):
        # index.html may be at repo root (GitHub web upload) or static/
        cands=[os.path.join(ROOT,name),os.path.join(ROOT,"static",name)]
        fn=next((x for x in cands if os.path.isfile(x)),None)
        if not fn: return self.send_json({"error":"no ui"},404)
        b=open(fn,"rb").read(); self.send_response(200)
        self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def upload_file(self,name):
        name=os.path.basename(name); fn=os.path.join(UPLOADS,name)
        if not os.path.isfile(fn): return self.send_json({"error":"not found"},404)
        size=os.path.getsize(fn); rng=self.headers.get("Range"); start,end=0,size-1
        if rng:
            m=re.match(r"bytes=(\d+)-(\d*)",rng)
            if m: start=int(m.group(1)); end=int(m.group(2)) if m.group(2) else size-1
        end=min(end,size-1); length=end-start+1
        self.send_response(206 if rng else 200)
        self.send_header("Content-Type",mimetypes.guess_type(fn)[0] or "application/octet-stream")
        self.send_header("Accept-Ranges","bytes"); self.send_header("Content-Length",str(length))
        if rng: self.send_header("Content-Range",f"bytes {start}-{end}/{size}")
        self.end_headers()
        with open(fn,"rb") as f:
            f.seek(start); left=length
            while left>0:
                chunk=f.read(min(65536,left))
                if not chunk: break
                self.wfile.write(chunk); left-=len(chunk)

if __name__=="__main__":
    init(); port=int(os.environ.get("PORT","8080"))
    print(f"masr-server on :{port} data={DATA}",flush=True)
    ThreadingHTTPServer(("0.0.0.0",port),H).serve_forever()
