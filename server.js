// Лабораторна робота 2: автентифікація, SHA-256 і JWT.
// Запуск:  npm install  →  npm start  →  http://localhost:3000
// Хеш пароля для config.json:  node server.js hash Тарас

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const jwt = require("jsonwebtoken");

const sha256 = text => crypto.createHash("sha256").update(text, "utf8").digest("hex");

if (process.argv[2] === "hash") {
  const word = process.argv.slice(3).join(" ");
  if (!word) { console.log("Вкажіть пароль: node server.js hash Тарас"); process.exit(1); }
  console.log(sha256(word));
  process.exit(0);
}

// ---------- база користувачів ----------
// Пароль у базі зберігається лише як SHA-256 (без солі).
// Відредагуйте config.json або згенеруйте його на сайті (вкладка JWT → «Завантажити config.json»).
const DEFAULT_CONFIG = {
  secret: "IvanIvanenko",                  // ваше ім'я і прізвище у форматі FirstnameLastname
  expiresInSeconds: 14 * 60,               // час дії токена = ваш номер у списку (тут 14 хвилин)
  users: [
    { id: 14, login: "Ivanenko",  passwordHash: sha256("Ivan") },    // ви
    { id: 13, login: "Petrenko",  passwordHash: sha256("Petro") },   // попередній у списку
    { id: 15, login: "Sydorenko", passwordHash: sha256("Oksana") }   // наступний у списку
  ]
};

const configPath = path.join(__dirname, "config.json");
const config = fs.existsSync(configPath)
  ? JSON.parse(fs.readFileSync(configPath, "utf8"))
  : DEFAULT_CONFIG;

const findUser = (login, password) => {
  const hash = sha256(password);                       // перевірка теж іде через хеш
  return config.users.find(u => u.login === login && u.passwordHash === hash);
};

// ---------- сервер ----------
const app = express();
app.use(express.json());
app.use((req, res, next) => {                         // дозволяє сайту з іншого домену звертатися до сервера
  res.set("Access-Control-Allow-Origin", "*");
  res.set("Access-Control-Allow-Headers", "Authorization, Content-Type");
  res.set("Access-Control-Expose-Headers", "WWW-Authenticate");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

// Basic Auth: заголовок "Authorization: Basic base64(login:password)"
function basicAuth(req, res, next) {
  const header = req.get("Authorization") || "";
  if (!header.startsWith("Basic ")) {
    res.set("WWW-Authenticate", 'Basic realm="lab2", charset="UTF-8"');
    return res.status(401).json({ error: "Потрібна авторизація: передайте логін і пароль (Basic Auth)" });
  }
  const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
  const sep = decoded.indexOf(":");
  const login = decoded.slice(0, sep), password = decoded.slice(sep + 1);
  const user = findUser(login, password);
  if (!user) return res.status(401).json({ error: "Невірний логін або пароль" });
  req.user = user;
  next();
}

// Bearer: заголовок "Authorization: Bearer <JWT>"
function bearerAuth(req, res, next) {
  const header = req.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) return res.status(401).json({ error: "Токен відсутній. Передайте Authorization: Bearer <token>" });
  try {
    req.token = jwt.verify(header.slice(7).trim(), config.secret, { algorithms: ["HS256"] });
    next();
  } catch (e) {
    const msg = e.name === "TokenExpiredError" ? "Термін дії токена минув" : "Недійсний токен: підпис не збігається або токен пошкоджено";
    res.status(401).json({ error: msg });
  }
}

// Завдання 3: шлях /login доступний лише авторизованому користувачу
app.get("/login", basicAuth, (req, res) => {
  res.json({ message: `Користувача ${req.user.login} (id ${req.user.id}) успішно авторизовано` });
});

// Завдання 4: видача JWT (логін і id у payload, HS256, secret = FirstnameLastname)
app.post("/token", basicAuth, (req, res) => {
  const token = jwt.sign(
    { login: req.user.login, id: req.user.id },
    config.secret,
    { algorithm: "HS256", expiresIn: config.expiresInSeconds }
  );
  res.json({ token, expiresInSeconds: config.expiresInSeconds });
});

// Завдання 4 г': шлях, доступний лише з валідним токеном
app.get("/protected", bearerAuth, (req, res) => {
  res.json({ message: "Доступ дозволено: токен валідний", user: { login: req.token.login, id: req.token.id }, expiresAt: new Date(req.token.exp * 1000).toISOString() });
});

// Службовий шлях: сайт перевіряє, чи запущено справжній сервер
app.get("/health", (req, res) => {
  res.json({ ok: true, app: "crypto-labs", expiresInSeconds: config.expiresInSeconds, users: config.users.map(({ id, login, passwordHash }) => ({ id, login, passwordHash })) });
});

// Віддаємо лише сторінку сайту, а не всю папку: config.json із secret має лишатися на сервері
app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Сервер запущено: http://localhost:${PORT}`);
  console.log(`Конфігурація: ${fs.existsSync(configPath) ? "config.json" : "типова (config.json не знайдено)"}`);
});
