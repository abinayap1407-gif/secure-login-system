require("dotenv").config();

const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const Joi = require("joi");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const initSqlJs = require("sql.js");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const DB_PATH = path.join(__dirname, "database.db");

app.use(helmet());
app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

app.use(session({
  name: "securelogin.sid",
  secret: process.env.SESSION_SECRET || "development-only-change-this-secret-before-deployment",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 30
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: "Too many attempts. Please try again after 15 minutes."
});

const registerSchema = Joi.object({
  username: Joi.string().trim().alphanum().min(3).max(25).required(),
  email: Joi.string().trim().lowercase().email().max(254).required(),
  password: Joi.string().min(8).max(72).required()
});

const loginSchema = Joi.object({
  email: Joi.string().trim().lowercase().email().max(254).required(),
  password: Joi.string().min(8).max(72).required()
});

let db;

function saveDatabase() {
  fs.writeFileSync(DB_PATH, Buffer.from(db.export()));
}

function getUserByEmail(email) {
  const statement = db.prepare("SELECT id, username, email, password_hash FROM users WHERE email = ?");
  statement.bind([email]);
  const user = statement.step() ? statement.getAsObject() : null;
  statement.free();
  return user;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, character => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[character]);
}

app.get("/", (req, res) => res.redirect("/login"));

app.get("/register", (req, res) => res.sendFile(path.join(__dirname, "public", "register.html")));
app.get("/login", (req, res) => res.sendFile(path.join(__dirname, "public", "login.html")));

app.post("/register", authLimiter, async (req, res, next) => {
  try {
    const { error, value } = registerSchema.validate(req.body, { abortEarly: true });
    if (error) return res.status(400).send(pageMessage("Registration error", error.details[0].message, "/register"));

    if (getUserByEmail(value.email)) {
      return res.status(409).send(pageMessage("Registration error", "An account with this email already exists.", "/register"));
    }

    const passwordHash = await bcrypt.hash(value.password, 12);

    // Parameterized SQL query prevents SQL injection.
    db.run(
      "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
      [value.username, value.email, passwordHash]
    );
    saveDatabase();

    res.status(201).send(pageMessage("Account created", "Registration successful. You can now log in.", "/login"));
  } catch (error) {
    next(error);
  }
});

app.post("/login", authLimiter, async (req, res, next) => {
  try {
    const { error, value } = loginSchema.validate(req.body, { abortEarly: true });
    if (error) return res.status(400).send(pageMessage("Login error", "Enter a valid email and password (at least 8 characters).", "/login"));

    const user = getUserByEmail(value.email);
    const passwordMatches = user
      ? await bcrypt.compare(value.password, user.password_hash)
      : false;

    if (!passwordMatches) {
      return res.status(401).send(pageMessage("Login failed", "Incorrect email or password.", "/login"));
    }

    req.session.regenerate(sessionError => {
      if (sessionError) return next(sessionError);
      req.session.user = { id: user.id, username: user.username, email: user.email };
      res.redirect("/dashboard");
    });
  } catch (error) {
    next(error);
  }
});

app.get("/dashboard", (req, res) => {
  if (!req.session.user) return res.redirect("/login");
  const username = escapeHtml(req.session.user.username);
  res.send(`<!doctype html>
  <html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Dashboard</title><link rel="stylesheet" href="/style.css"></head>
  <body><main class="card"><h1>Welcome, ${username}!</h1>
  <p>You are successfully logged in.</p>
  <p class="success">Your account is protected by password hashing, input validation and session management.</p>
  <form method="POST" action="/logout"><button type="submit">Logout</button></form></main></body></html>`);
});

app.post("/logout", (req, res, next) => {
  req.session.destroy(error => {
    if (error) return next(error);
    res.clearCookie("securelogin.sid");
    res.redirect("/login");
  });
});

function pageMessage(title, message, link) {
  return `<!doctype html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title><link rel="stylesheet" href="/style.css"></head><body><main class="card"><h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p><a class="button-link" href="${link}">Continue</a></main></body></html>`;
}

app.use((req, res) => res.status(404).send(pageMessage("Page not found", "The requested page does not exist.", "/login")));

app.use((error, req, res, next) => {
  console.error("Application error:", error.message);
  res.status(500).send(pageMessage("Something went wrong", "Please try again later.", "/login"));
});

initSqlJs().then(SQL => {
  db = fs.existsSync(DB_PATH)
    ? new SQL.Database(new Uint8Array(fs.readFileSync(DB_PATH)))
    : new SQL.Database();

  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
  )`);
  saveDatabase();

  app.listen(PORT, () => {
    console.log(`Secure Login System running at http://localhost:${PORT}`);
  });
}).catch(error => {
  console.error("Could not initialize database:", error);
  process.exit(1);
});
