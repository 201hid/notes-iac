import express from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import pg from "pg";

const app = express();
app.use(express.json());

const { Pool } = pg;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT now()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS notes (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL DEFAULT 'Untitled',
      content TEXT NOT NULL DEFAULT '',
      updated_at TIMESTAMP DEFAULT now()
    );
  `);
}

function auth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Missing token" });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid token" });
  }
}

app.get("/health", (_, res) => res.json({ ok: true }));

app.post("/auth/signup", async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: "email and password required" });

  const password_hash = await bcrypt.hash(password, 10);
  try {
    const r = await pool.query(
      "INSERT INTO users(email, password_hash) VALUES($1,$2) RETURNING id",
      [email.toLowerCase(), password_hash]
    );
    const token = jwt.sign({ userId: r.rows[0].id }, process.env.JWT_SECRET, { expiresIn: "7d" });
    res.json({ token });
  } catch (e) {
    if (String(e).toLowerCase().includes("duplicate")) return res.status(409).json({ error: "Email already used" });
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: "email and password required" });

  const r = await pool.query("SELECT id, password_hash FROM users WHERE email=$1", [email.toLowerCase()]);
  if (r.rowCount === 0) return res.status(401).json({ error: "Invalid credentials" });

  const ok = await bcrypt.compare(password, r.rows[0].password_hash);
  if (!ok) return res.status(401).json({ error: "Invalid credentials" });

  const token = jwt.sign({ userId: r.rows[0].id }, process.env.JWT_SECRET, { expiresIn: "7d" });
  res.json({ token });
});

app.get("/notes", auth, async (req, res) => {
  const r = await pool.query(
    "SELECT id,title,content,updated_at FROM notes WHERE user_id=$1 ORDER BY updated_at DESC",
    [req.userId]
  );
  res.json(r.rows);
});

app.post("/notes", auth, async (req, res) => {
  const { title = "Untitled", content = "" } = req.body || {};
  const r = await pool.query(
    "INSERT INTO notes(user_id,title,content,updated_at) VALUES($1,$2,$3,now()) RETURNING id,title,content,updated_at",
    [req.userId, title, content]
  );
  res.json(r.rows[0]);
});

app.put("/notes/:id", auth, async (req, res) => {
  const noteId = Number(req.params.id);
  const { title, content } = req.body || {};

  const r = await pool.query(
    `UPDATE notes
     SET title = COALESCE($1, title),
         content = COALESCE($2, content),
         updated_at = now()
     WHERE id=$3 AND user_id=$4
     RETURNING id,title,content,updated_at`,
    [title ?? null, content ?? null, noteId, req.userId]
  );
  if (r.rowCount === 0) return res.status(404).json({ error: "Note not found" });
  res.json(r.rows[0]);
});

app.delete("/notes/:id", auth, async (req, res) => {
  const noteId = Number(req.params.id);
  const r = await pool.query("DELETE FROM notes WHERE id=$1 AND user_id=$2 RETURNING id", [noteId, req.userId]);
  if (r.rowCount === 0) return res.status(404).json({ error: "Note not found" });
  res.json({ ok: true });
});

const port = process.env.PORT || 4000;

await initDb();
app.listen(port, () => console.log(`API running on ${port}`));

