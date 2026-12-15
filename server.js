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

  add.run(
    "Tư vấn & hỗ trợ Roblox",
    "Tư vấn trải nghiệm và cài đặt an toàn.",
    20000
  );

  add.run(
    "Hướng dẫn bảo mật tài khoản",
    "Hướng dẫn bật bảo mật và bảo vệ tài khoản.",
    15000
  );

  add.run(
    "Tư vấn game Roblox",
    "Tư vấn lựa chọn game và mẹo chơi.",
    10000
  );
}

const adminEmail = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const adminPassword = process.env.ADMIN_PASSWORD || "";

if (adminEmail && adminPassword) {
  const exists = db.prepare(
    "SELECT id FROM users WHERE email=?"
  ).get(adminEmail);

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

const clean = (v, max = 120) =>
  String(v ?? "").trim().slice(0, max);

const money = n =>
  Number.isSafeInteger(n) && n > 0 && n <= 10000000;

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({
      error: "Vui lòng đăng nhập."
    });
  }

  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({
