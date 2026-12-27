const http = require("node:http"),
  fs = require("node:fs"),
  crypto = require("node:crypto"),
  { DatabaseSync } = require("node:sqlite");
const {
  RESEND_API_KEY,
  MAIL_FROM,
  ADMIN_EMAIL,
  PORT = 3000,
  ORIGIN,
  TURN_URL,
  TURN_USER,
  TURN_PASS,
} = process.env;
const origin = ORIGIN,
  validEmail = (v) =>
    typeof v === "string" &&
    v.length <= 254 &&
    /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,63}$/i.test(v);
if (
  !RESEND_API_KEY ||
  !MAIL_FROM ||
  !validEmail(ADMIN_EMAIL) ||
  !origin?.startsWith("https://") ||
  new URL(origin).origin !== origin ||
  !/^[0-9a-f]{64}$/i.test(process.env.DATA_KEY || "")
)
  throw Error("Check email, origin and key settings");
const scrypt = require("node:util").promisify(crypto.scrypt);
let busy = false;
async function hashPassword(password, salt) {
  check(!busy, "چند لحظه بعد دوباره تلاش کن");
  busy = true;
  try {
    return await scrypt(password, salt, 64, {
      N: 131072,
      r: 8,
      p: 1,
      maxmem: 192 * 1024 * 1024,
    });
  } finally {
    busy = false;
  }
}
process.umask(0o077);
const master = Buffer.from(process.env.DATA_KEY, "hex");
const derive = (label) =>
  crypto.createHmac("sha256", master).update(label).digest();
const emailId = (value) =>
  crypto
    .createHmac("sha256", derive("email"))
    .update(value.toLowerCase())
    .digest("hex");
const owner = emailId(ADMIN_EMAIL),
  db = new DatabaseSync(process.env.DB_PATH || "nexora-email.db");
db.exec(
  "CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY, fingerprint TEXT)",
);
const fingerprint = derive("key-check").toString("hex");
db.prepare("INSERT OR IGNORE INTO settings VALUES(1,?)").run(fingerprint);
if (
  db.prepare("SELECT fingerprint FROM settings WHERE id=1").get()
    .fingerprint !== fingerprint
)
  throw Error("Wrong DATA_KEY");
function seal(text, room, uid) {
  const iv = crypto.randomBytes(12),
    c = crypto.createCipheriv("aes-256-gcm", derive("messages"), iv);
  c.setAAD(Buffer.from(`${room}:${uid}`));
  return Buffer.concat([
    iv,
    c.update(text, "utf8"),
    c.final(),
    c.getAuthTag(),
  ]).toString("base64");
}
function unseal(row) {
  const b = Buffer.from(row.body, "base64"),
    c = crypto.createDecipheriv(
      "aes-256-gcm",
      derive("messages"),
      b.subarray(0, 12),
    );
  c.setAAD(Buffer.from(`${row.room}:${row.uid}`));
  c.setAuthTag(b.subarray(-16));
  return {
    ...row,
    body: Buffer.concat([c.update(b.subarray(12, -16)), c.final()]).toString(
      "utf8",
    ),
  };
}
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,salt TEXT NOT NULL,hash BLOB NOT NULL,name TEXT,blocked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS rooms(id INTEGER PRIMARY KEY,title TEXT, creator INTEGER,pair TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY,room INTEGER,uid INTEGER,body TEXT,at INTEGER,flag INTEGER DEFAULT 0);
INSERT OR IGNORE INTO rooms VALUES(1,'کافهٔ همگانی',0,NULL);`);
const q = (s) => db.prepare(s),
  sessions = new Map(),
  codes = new Map(),
  streams = new Map(),
  limits = new Map(),
  now = Date.now;
function check(ok, message = "دسترسی مجاز نیست") {
  if (!ok) throw Error(message);
}
function rate(key, n, ms) {
  let l = limits.get(key);
  if (!l || l.end < now()) limits.set(key, (l = { end: now() + ms, n: 0 }));
  check(++l.n <= n, "کمی بعد دوباره تلاش کن");
}
setInterval(() => {
  for (const m of [limits, sessions, codes])
    for (const [k, v] of m) if (v.end < now()) m.delete(k);
  for (const [r, s] of streams)
    if (!sessions.has(s.key)) r.end();
    else r.write(": ping\n\n");
}, 20000);
const member = (r, id) =>
  r && (!r.pair || r.pair.split(":").includes(String(id)));
function push(data, filter = () => true) {
  for (const [r, s] of streams)
    if (filter(s)) r.write("data: " + JSON.stringify(data) + "\n\n");
}
http
  .createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
    );
    const send = (x) => {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(x));
    };
    try {
      if (req.url === "/") {
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        return res.end(fs.readFileSync("index.html"));
      }

      check(
        req.headers.origin === origin ||
          (req.url === "/events" && !req.headers.origin),
      );
      const key = req.headers.cookie?.match(/(?:^|; )sid=([a-f0-9]+)/)?.[1],
        session = sessions.get(key),
        u =
          session?.end > now() &&
          q("select * from users where id=?").get(session.id);
      if (req.url === "/events") {
        check(u && !u.blocked);
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "X-Accel-Buffering": "no",
        });
        res.write(": open\n\n");
        streams.set(res, { key, id: u.id });
        res.on("close", () => streams.delete(res));
        return;
      }
      check(req.method === "POST" && req.url === "/api");
      let raw = "";
      req.setEncoding("utf8");
      for await (const c of req) {
        raw += c;
        check(raw.length < 20000);
      }
      const { op, email, password, code, id, text, signal } = JSON.parse(raw);
      if (["otp", "register", "login"].includes(op)) {
        check(validEmail(email), "ایمیل معتبر وارد کن");
        const eid = emailId(email);
        if (op === "otp") {
          rate(eid, 1, 60000);
          rate("daily" + eid, 6, 86400000);
          rate("total", 50, 3600000);
          const pin = String(crypto.randomInt(100000, 1000000));
          const r = await fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: {
              Authorization: `Bearer ${RESEND_API_KEY}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              from: MAIL_FROM,
              to: [email],
              subject: "کد تأیید نکسورا",
              text: `کد تأیید شما: ${pin}\nاعتبار: ۱۰ دقیقه. کد را در اختیار کسی نگذارید.`,
            }),
            signal: AbortSignal.timeout(12000),
          });
          check(r.ok, "ارسال ایمیل ناموفق بود");
          codes.set(eid, { pin, end: now() + 600000, left: 5 });
          return send({});
        }
        check(
          typeof password === "string" &&
            password.length >= 12 &&
            password.length <= 128,
          "رمز باید بین ۱۲ و ۱۲۸ نویسه باشد",
        );
        rate("auth" + eid, 12, 600000);
        rate("authTotal", 100, 60000);
        if (op === "register" || eid === owner) {
          const item = codes.get(eid);
          check(
            item && item.end > now() && item.left-- > 0 && item.pin === code,
            "کد اشتباه یا منقضی شده",
          );
          codes.delete(eid);
        }
        let user = q("select * from users where email=?").get(eid);
        const salt = user?.salt || crypto.randomBytes(16).toString("hex"),
          hash = await hashPassword(password, salt);
        if (op === "register") {
          check(!user, "قبلاً ثبت‌نام کردی؛ گزینهٔ ورود را بزن");
          q("insert into users(email,name,salt,hash) values(?,?,?,?)").run(
            eid,
            eid === owner
              ? "مدیر سایت"
              : "کاربر " + crypto.randomInt(1000, 10000),
            salt,
            hash,
          );
          user = q("select * from users where email=?").get(eid);
        } else
          check(
            user && crypto.timingSafeEqual(user.hash, hash),
            "ایمیل یا رمز اشتباه است",
          );
        check(!user.blocked, "حساب مسدود است");
        const token = crypto.randomBytes(32).toString("hex");
        sessions.set(token, { id: user.id, end: now() + 86400000 });
        res.setHeader(
          "Set-Cookie",
          `sid=${token}; HttpOnly; SameSite=Strict; Path=/; Secure`,
        );
        push({ refresh: true });
        return send({});
      }
      if (!u || u.blocked) return send({ logout: true });
      const admin = u.email === owner;
      rate("u" + u.id, 240, 60000);
      if (op === "logout") {
        sessions.delete(key);
        for (const [r, s] of streams) if (s.key === key) r.end();
        return send({ logout: true });
      }
      if (op === "state")
        return send({
          me: u.id,
          admin,
          users: q(
            "select id,name,blocked from users where blocked=0 or ?",
          ).all(+admin),
          rooms: q("select * from rooms")
            .all()
            .filter((r) => member(r, u.id)),
          reports: admin
            ? q("select id,room,uid,body from msgs where flag=1")
                .all()
                .map(unseal)
            : [],
          ice: [
            { urls: "stun:stun.l.google.com:19302" },
            ...(TURN_URL
              ? [{ urls: TURN_URL, username: TURN_USER, credential: TURN_PASS }]
              : []),
          ],
        });
      check(Number.isSafeInteger(id));
      const r = q("select * from rooms where id=?").get(id);
      if (op === "history") {
        check(member(r, u.id));
        return send(
          q(
            "select id,room,uid,body,at from msgs where room=? order by id desc limit 100",
          )
            .all(id)
            .map(unseal)
            .reverse(),
        );
      }
      if (op === "signal") {
        check(member(r, u.id) && r.pair);
        const other = +r.pair.split(":").find((x) => +x !== u.id);
        check(
          [...streams.values()].some((s) => s.id === other),
          "کاربر آنلاین نیست",
        );
        push({ signal, id, from: u.id }, (s) => s.id === other);
        return send({});
      }
      rate("write" + u.id, 35, 60000);
      if (["name", "group", "post"].includes(op))
        check(
          typeof text === "string" &&
            text.trim() &&
            text.length <= (op === "post" ? 1500 : 32),
          "متن خالی یا طولانی است",
        );
      if (op === "post") {
        check(member(r, u.id));
        q("insert into msgs(room,uid,body,at) values(?,?,?,?)").run(
          id,
          u.id,
          seal(text, id, u.id),
          now(),
        );
        push({ room: id }, (s) => member(r, s.id));
        return send({});
      } else if (op === "name")
        q("update users set name=? where id=?").run(text, u.id);
      else if (op === "group") {
        const result = q("insert into rooms(title,creator) values(?,?)").run(
          text,
          u.id,
        );
        push({ refresh: true });
        return send({ id: result.lastInsertRowid });
      } else if (op === "dm") {
        check(
          id !== u.id &&
            q("select id from users where id=? and blocked=0").get(id),
        );
        const pair = [id, u.id].sort().join(":");
        q("insert or ignore into rooms(pair) values(?)").run(pair);
        push({ refresh: true }, (s) => [id, u.id].includes(s.id));
        return send(q("select id from rooms where pair=?").get(pair));
      } else if (op === "block") {
        check(admin && id !== u.id);
        q("update users set blocked=1-blocked where id=?").run(id);
        for (const [k, s] of sessions) if (s.id === id) sessions.delete(k);
        for (const [stream, s] of streams) if (s.id === id) stream.end();
      } else if (op === "remove") {
        check(r && !r.pair && id !== 1 && (admin || r.creator === u.id));
        q("delete from rooms where id=?").run(id);
        q("delete from msgs where room=?").run(id);
      } else if (op === "delete" || op === "report") {
        const m = q("select * from msgs where id=?").get(id);
        check(m);
        const room = q("select * from rooms where id=?").get(m.room);
        if (op === "report") {
          check(member(room, u.id));
          q("update msgs set flag=1 where id=?").run(id);
        } else {
          check(
            m.uid === u.id ||
              room.creator === u.id ||
              (admin && (!room.pair || m.flag)),
          );
          q("delete from msgs where id=?").run(id);
        }
      } else check(false);
      push({ refresh: true });
      send({});
    } catch (e) {
      send({
        error: /^[آ-ی]/.test(e.message) ? e.message : "درخواست ناموفق بود",
      });
    }
  })
  .listen(+PORT, process.env.RENDER === "true" ? "0.0.0.0" : (process.env.HOST || "127.0.0.1"), () => console.log(origin));
