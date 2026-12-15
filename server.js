require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DB_FILE = process.env.DB_FILE || "./data/store.db";

fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });

const db = new Database(DB_FILE);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 balance INTEGER NOT NULL DEFAULT 0,
 role TEXT NOT NULL DEFAULT 'user',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 description TEXT NOT NULL,
 price INTEGER NOT NULL,
 active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS deposits (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 amount INTEGER NOT NULL,
 transfer_code TEXT NOT NULL UNIQUE,
 status TEXT NOT NULL DEFAULT 'pending',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 product_id INTEGER NOT NULL REFERENCES products(id),
 amount INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

if (db.prepare("SELECT COUNT(*) n FROM products").get().n === 0) {
  const add = db.prepare(
    "INSERT INTO products(name,description,price) VALUES(?,?,?)"
  );

  add.run("Tư vấn & hỗ trợ Roblox", "Tư vấn trải nghiệm và cài đặt an toàn.", 20000);
  add.run("Hướng dẫn bảo mật tài khoản", "Hướng dẫn bảo vệ tài khoản.", 15000);
  add.run("Tư vấn game Roblox", "Tư vấn lựa chọn game và mẹo chơi.", 10000);
}

const adminEmail = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const adminPassword = process.env.ADMIN_PASSWORD || "";

if (adminEmail && adminPassword) {
  const exists = db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail);

  if (!exists) {
    const hash = bcrypt.hashSync(adminPassword, 12);
    db.prepare(
      "INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')"
    ).run("Administrator", adminEmail, hash);
  }
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use(session({
  store: new SQLiteStore({
    db: "sessions.db",
    dir: path.dirname(DB_FILE)
  }),
  secret: process.env.SESSION_SECRET || "development-only-change-this-secret",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 24
  }
}));

app.use("/api/auth", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30
}));

app.use("/api", rateLimit({
  windowMs: 60 * 1000,
  limit: 120
}));

const clean = (v, max = 120) => String(v ?? "").trim().slice(0, max);
const money = n => Number.isSafeInteger(n) && n > 0 && n <= 10000000;

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: "Vui lòng đăng nhập." });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: "Vui lòng đăng nhập." });
  }

  const user = db.prepare(
    "SELECT role FROM users WHERE id=?"
  ).get(req.session.userId);

  if (!user || user.role !== "admin") {
    return res.status(403).json({ error: "Không có quyền quản trị." });
  }

  next();
}

function publicUser(id) {
  return db.prepare(
    "SELECT id,name,email,balance,role,created_at FROM users WHERE id=?"
  ).get(id);
}

app.get("/api/config", (req, res) => {
  res.json({
    storeName: process.env.STORE_NAME || "Anbui STORE",
    bankReady: Boolean(
      process.env.BANK_ID &&
      process.env.BANK_ACCOUNT &&
      process.env.BANK_ACCOUNT_NAME
    ),
    bank: {
      id: process.env.BANK_ID || "",
      account: process.env.BANK_ACCOUNT || "",
      accountName: process.env.BANK_ACCOUNT_NAME || ""
    }
  });
});

app.post("/api/auth/register", async (req, res) => {
  const name = clean(req.body.name, 60);
  const email = clean(req.body.email, 120).toLowerCase();
  const password = String(req.body.password || "");

  if (
    name.length < 2 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    password.length < 8
  ) {
    return res.status(400).json({
      error: "Tên tối thiểu 2 ký tự, email hợp lệ và mật khẩu ít nhất 8 ký tự."
    });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare(
      "INSERT INTO users(name,email,password_hash) VALUES(?,?,?)"
    ).run(name, email, hash);

    req.session.userId = Number(result.lastInsertRowid);
    res.json({ user: publicUser(req.session.userId) });
  } catch (e) {
    if (String(e).includes("UNIQUE")) {
      return res.status(409).json({ error: "Email đã được sử dụng." });
    }
    res.status(500).json({ error: "Không thể tạo tài khoản." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const email = clean(req.body.email, 120).toLowerCase();
  const password = String(req.body.password || "");

  const user = db.prepare("SELECT * FROM users WHERE email=?").get(email);

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({
      error: "Email hoặc mật khẩu không đúng."
    });
  }

  req.session.regenerate(err => {
    if (err) {
      return res.status(500).json({
        error: "Không thể tạo phiên đăng nhập."
      });
    }

    req.session.userId = user.id;
    res.json({ user: publicUser(user.id) });
  });
});

app.post("/api/auth/logout", (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/me", (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  res.json({ user: publicUser(req.session.userId) });
});

app.get("/api/products", (req, res) => {
  res.json({
    products: db.prepare(
      "SELECT id,name,description,price FROM products WHERE active=1 ORDER BY id"
    ).all()
  });
});

app.post("/api/deposits", requireAuth, (req, res) => {
  const amount = Number(req.body.amount);

  if (!money(amount) || amount < 10000 || amount % 1000 !== 0) {
    return res.status(400).json({
      error: "Số tiền nạp tối thiểu 10.000đ và phải là bội số 1.000đ."
    });
  }

  const bank = {
    id: process.env.BANK_ID || "",
    account: process.env.BANK_ACCOUNT || "",
    accountName: process.env.BANK_ACCOUNT_NAME || ""
  };

  if (!bank.id || !bank.account || !bank.accountName) {
    return res.status(503).json({
      error: "Shop chưa cấu hình thông tin ngân hàng."
    });
  }

  const transferCode =
    "ABS" + crypto.randomBytes(4).toString("hex").toUpperCase();

  const result = db.prepare(
    "INSERT INTO deposits(user_id,amount,transfer_code) VALUES(?,?,?)"
  ).run(req.session.userId, amount, transferCode);

  const qr =
    `https://img.vietqr.io/image/${encodeURIComponent(bank.id)}-${encodeURIComponent(bank.account)}-compact2.png?amount=${amount}&addInfo=${encodeURIComponent(transferCode)}&accountName=${encodeURIComponent(bank.accountName)}`;

  res.json({
    deposit: {
      id: Number(result.lastInsertRowid),
      amount,
      transferCode,
      status: "pending"
    },
    bank,
    qr
  });
});

app.get("/api/history", requireAuth, (req, res) => {
  const deposits = db.prepare(
    "SELECT id,amount,transfer_code,status,created_at FROM deposits WHERE user_id=? ORDER BY id DESC LIMIT 50"
  ).all(req.session.userId);

  const orders = db.prepare(`
    SELECT o.id,o.amount,o.status,o.created_at,p.name product_name
    FROM orders o
    JOIN products p ON p.id=o.product_id
    WHERE o.user_id=?
    ORDER BY o.id DESC LIMIT 50
  `).all(req.session.userId);

  res.json({ deposits, orders });
});

app.post("/api/orders", requireAuth, (req, res) => {
  const productId = Number(req.body.productId);

  const product = db.prepare(
    "SELECT * FROM products WHERE id=? AND active=1"
  ).get(productId);

  if (!product) {
    return res.status(404).json({ error: "Sản phẩm không tồn tại." });
  }

  const transact = db.transaction(() => {
    const user = db.prepare(
      "SELECT balance FROM users WHERE id=?"
    ).get(req.session.userId);

    if (user.balance < product.price) throw new Error("INSUFFICIENT");

    db.prepare(
      "UPDATE users SET balance=balance-? WHERE id=?"
    ).run(product.price, req.session.userId);

    const result = db.prepare(
      "INSERT INTO orders(user_id,product_id,amount) VALUES(?,?,?)"
    ).run(req.session.userId, product.id, product.price);

    return Number(result.lastInsertRowid);
  });

  try {
    const orderId = transact();
    res.json({
      ok: true,
      orderId,
      message: "Đã tạo đơn hàng. Shop sẽ liên hệ để xử lý."
    });
  } catch (e) {
    if (e.message === "INSUFFICIENT") {
      return res.status(400).json({
        error: "Số dư không đủ. Vui lòng nạp tiền."
      });
    }
    res.status(500).json({ error: "Không thể tạo đơn hàng." });
  }
});

app.get("/api/admin/deposits", requireAdmin, (req, res) => {
  res.json({
    deposits: db.prepare(`
      SELECT d.*,u.name,u.email
      FROM deposits d
      JOIN users u ON u.id=d.user_id
      ORDER BY CASE d.status WHEN 'pending' THEN 0 ELSE 1 END,d.id DESC
      LIMIT 200
    `).all()
  });
});

app.post("/api/admin/deposits/:id/approve", requireAdmin, (req, res) => {
  const id = Number(req.params.id);

  const approve = db.transaction(() => {
    const d = db.prepare(
      "SELECT * FROM deposits WHERE id=?"
    ).get(id);

    if (!d || d.status !== "pending") throw new Error("NOT_PENDING");

    db.prepare(
      "UPDATE deposits SET status='paid',reviewed_at=CURRENT_TIMESTAMP WHERE id=?"
    ).run(id);

    db.prepare(
      "UPDATE users SET balance=balance+? WHERE id=?"
    ).run(d.amount, d.user_id);
  });

  try {
    approve();
    res.json({ ok: true });
  } catch (e) {
    res.status(409).json({
      error: "Giao dịch không tồn tại hoặc đã được xử lý."
    });
  }
});

app.post("/api/admin/deposits/:id/reject", requireAdmin, (req, res) => {
  const result = db.prepare(
    "UPDATE deposits SET status='rejected',reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'"
  ).run(Number(req.params.id));

  if (!result.changes) {
    return res.status(409).json({
      error: "Giao dịch không tồn tại hoặc đã được xử lý."
    });
  }

  res.json({ ok: true });
});

app.get("/api/admin/orders", requireAdmin, (req, res) => {
  res.json({
    orders: db.prepare(`
      SELECT o.*,u.email,p.name product_name
      FROM orders o
      JOIN users u ON u.id=o.user_id
      JOIN products p ON p.id=o.product_id
      ORDER BY o.id DESC LIMIT 200
    `).all()
  });
});

app.post("/api/admin/orders/:id/status", requireAdmin, (req, res) => {
  const status = clean(req.body.status, 20);

  if (!["processing", "completed", "cancelled"].includes(status)) {
    return res.status(400).json({
      error: "Trạng thái không hợp lệ."
    });
  }

  const result = db.prepare(
    "UPDATE orders SET status=? WHERE id=? AND status='pending'"
  ).run(status, Number(req.params.id));

  if (!result.changes) {
    return res.status(409).json({
      error: "Đơn không tồn tại hoặc không còn ở trạng thái chờ."
    });
  }

  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, "public")));

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(PORT, () => {
  console.log(`Anbui STORE running at http://localhost:${PORT}`);
});
