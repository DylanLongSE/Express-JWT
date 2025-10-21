import express from "express";
import jwt from "jsonwebtoken";
import Database from "better-sqlite3";
import bcrypt from "bcryptjs";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(express.json());

// Load environment variables and port
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error("Missing JWT_SECRET in .env");
  process.exit(1);
}

// Initialize SQLite and create a users table
const db = new Database("app.db");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL
  );
`);

// Create test user
const seedEmail = "test@example.com";
const existing = db
  .prepare("SELECT id FROM users WHERE email = ?")
  .get(seedEmail);
if (!existing) {
  const hash = bcrypt.hashSync("1234", 10);
  db.prepare(
    "INSERT INTO users (email, name, password_hash) VALUES (?, ?, ?)"
  ).run(seedEmail, "Test User", hash);
  console.log("Seeded user:", seedEmail, "password: 1234");
}

function signAccessToken(user) {
  return jwt.sign(
    { uid: user.id, email: user.email, name: user.name },
    JWT_SECRET,
    {
      expiresIn: "10m",
      subject: String(user.id),
      issuer: "express-jwt-sql",
      audience: "demo-clients",
    }
  );
}

function requireAuth(req, res, next) {
  try {
    const auth = req.headers.authorization || "";
    const [scheme, token] = auth.split(" ");
    if (scheme !== "Bearer" || !token) {
      return res
        .status(401)
        .json({ error: "Missing or invalid Authorization header" });
    }
    const payload = jwt.verify(token, JWT_SECRET, {
      issuer: "express-jwt-sql",
      audience: "demo-clients",
    });
    req.user = {
      id: Number(payload.sub),
      email: payload.email,
      name: payload.name,
    };
    next();
  } catch (e) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

// --- Routes ---

// Health
app.get("/", (_req, res) =>
  res.json({ ok: true, msg: "Express + JWT + SQLite demo" })
);

app.post("/login", (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: "email and password are required" });
  }
  const user = db
    .prepare("SELECT id, email, name, password_hash FROM users WHERE email = ?")
    .get(email);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: "Invalid credentials" });
  }
  const token = signAccessToken(user);
  res.json({ message: "Login success", token });
});

// Protected route
app.get("/profile", requireAuth, (req, res) => {
  const user = db
    .prepare("SELECT id, email, name FROM users WHERE id = ?")
    .get(req.user.id);
  res.json({ message: "Profile data", user });
});

app.listen(PORT, () => console.log(`Running at http://localhost:${PORT}`));
