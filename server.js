const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
require("dotenv").config();

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(express.json({ limit: "4mb" }));

const allowedOrigins = (process.env.FRONTEND_URL || "https://amtpioneerhub.github.io")
  .split(",").map(v => v.trim()).filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("Origin not allowed"));
  }
}));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 5, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000
});
pool.on("error", err => console.error("PostgreSQL pool error:", err.message));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
const writeLimiter = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
app.use("/api/auth", authLimiter);

function createToken(user) {
  return jwt.sign({ id: String(user.id), username: user.username }, process.env.JWT_SECRET, { expiresIn: "7d" });
}
function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ success: false, message: "Please log in first." });
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); next(); }
  catch { return res.status(401).json({ success: false, message: "Invalid or expired session." }); }
}
function cleanText(value, max) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}
function validImageData(value) {
  if (value == null || value === "") return true;
  if (typeof value !== "string") return false;
  if (!/^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(value)) return false;
  return Buffer.byteLength(value, "utf8") <= 2 * 1024 * 1024;
}
function publicUser(row) {
  return {
    id: row.id, username: row.username, displayName: row.display_name,
    email: row.email, bio: row.bio || "", avatar: row.avatar_data || null,
    role: row.role, createdAt: row.created_at
  };
}
function postObject(row) {
  return {
    id: row.id, body: row.body, image: row.image_data, createdAt: row.created_at,
    author: {
      id: row.author_id, username: row.username,
      displayName: row.display_name, avatar: row.avatar_data
    },
    reactionCount: row.reaction_count || 0, reacted: Boolean(row.reacted),
    commentCount: row.comment_count || 0, shareCount: row.share_count || 0,
    shared: Boolean(row.shared)
  };
}
const POST_SELECT = `
  SELECT p.id, p.body, p.image_data, p.created_at,
    u.id AS author_id, u.username, u.display_name, u.avatar_data,
    (SELECT COUNT(*)::int FROM post_reactions r WHERE r.post_id = p.id) AS reaction_count,
    EXISTS(SELECT 1 FROM post_reactions r WHERE r.post_id = p.id AND r.user_id = $1) AS reacted,
    (SELECT COUNT(*)::int FROM post_comments c WHERE c.post_id = p.id) AS comment_count,
    (SELECT COUNT(*)::int FROM post_shares s WHERE s.post_id = p.id) AS share_count,
    EXISTS(SELECT 1 FROM post_shares s WHERE s.post_id = p.id AND s.user_id = $1) AS shared
  FROM posts p JOIN users u ON u.id = p.user_id
`;

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ success: true, service: "AMT Pioneer Hub API", database: "connected", time: new Date().toISOString() });
  } catch (err) {
    console.error("Health check:", err.message);
    res.status(503).json({ success: false, service: "AMT Pioneer Hub API", database: "disconnected" });
  }
});

// AUTH
app.post("/api/auth/register", async (req, res) => {
  try {
    const username = cleanText(req.body.username, 24).toLowerCase();
    const displayName = cleanText(req.body.displayName, 50);
    const email = cleanText(req.body.email, 255).toLowerCase();
    const password = req.body.password;
    if (!/^[a-z0-9_]{3,24}$/.test(username) || displayName.length < 2 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        typeof password !== "string" || password.length < 8 || password.length > 72) {
      return res.status(400).json({ success: false, message: "Check your details. Password must be 8-72 characters." });
    }
    const hashed = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (username, display_name, email, password_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, username, display_name, email, bio, avatar_data, role, created_at`,
      [username, displayName, email, hashed]
    );
    const user = result.rows[0];
    res.status(201).json({ success: true, message: "Welcome to AMT Pioneer Hub!", token: createToken(user), user: publicUser(user) });
  } catch (err) {
    if (err.code === "23505") return res.status(409).json({ success: false, message: "Email or username is already registered." });
    console.error("Registration error:", err.message);
    res.status(500).json({ success: false, message: "Registration failed. Please try again." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const email = cleanText(req.body.email, 255).toLowerCase();
    const password = req.body.password;
    if (!email || typeof password !== "string") return res.status(400).json({ success: false, message: "Email and password are required." });
    const result = await pool.query(
      `SELECT id, username, display_name, email, password_hash, bio, avatar_data, role, created_at
       FROM users WHERE email = $1 LIMIT 1`, [email]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash)))
      return res.status(401).json({ success: false, message: "Incorrect email or password." });
    res.json({ success: true, message: "Login successful.", token: createToken(user), user: publicUser(user) });
  } catch (err) {
    console.error("Login error:", err.message);
    res.status(500).json({ success: false, message: "Login failed. Please try again." });
  }
});

app.get("/api/auth/me", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, display_name, email, bio, avatar_data, role, created_at
       FROM users WHERE id = $1 LIMIT 1`, [req.user.id]
    );
    if (!result.rows[0]) return res.status(404).json({ success: false, message: "Member not found." });
    res.json({ success: true, user: publicUser(result.rows[0]) });
  } catch (err) {
    console.error("Profile load error:", err.message);
    res.status(500).json({ success: false, message: "Could not load member profile." });
  }
});

app.patch("/api/users/me", authenticate, writeLimiter, async (req, res) => {
  try {
    const displayName = cleanText(req.body.displayName, 50);
    const bio = cleanText(req.body.bio, 250);
    const avatar = req.body.avatar == null ? null : req.body.avatar;
    if (displayName.length < 2) return res.status(400).json({ success: false, message: "Display name must be 2-50 characters." });
    if (!validImageData(avatar)) return res.status(400).json({ success: false, message: "Profile image must be PNG, JPG, WEBP or GIF and under 2 MB." });
    const result = await pool.query(
      `UPDATE users SET display_name = $1, bio = $2,
       avatar_data = COALESCE($3, avatar_data)
       WHERE id = $4
       RETURNING id, username, display_name, email, bio, avatar_data, role, created_at`,
      [displayName, bio, avatar, req.user.id]
    );
    if (!result.rows[0]) return res.status(404).json({ success: false, message: "Member not found." });
    res.json({ success: true, user: publicUser(result.rows[0]) });
  } catch (err) {
    console.error("Profile update error:", err.message);
    res.status(500).json({ success: false, message: "Could not update profile." });
  }
});

// FEED
app.get("/api/posts", authenticate, async (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 50);
    const before = req.query.before ? Number(req.query.before) : null;
    const params = [req.user.id, limit];
    let cursorSql = "";
    if (Number.isSafeInteger(before) && before > 0) { params.push(before); cursorSql = "AND p.id < $3"; }
    const result = await pool.query(
      `${POST_SELECT} WHERE p.is_deleted = FALSE ${cursorSql} ORDER BY p.id DESC LIMIT $2`, params
    );
    res.json({ success: true, posts: result.rows.map(postObject) });
  } catch (err) {
    console.error("Feed error:", err.message);
    res.status(500).json({ success: false, message: "Could not load the community feed." });
  }
});

// Load one shared post after a recipient signs in.
app.get("/api/posts/:id", authenticate, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ success: false, message: "Invalid post ID." });
    const result = await pool.query(`${POST_SELECT} WHERE p.id = $2 AND p.is_deleted = FALSE LIMIT 1`, [req.user.id, id]);
    if (!result.rows[0]) return res.status(404).json({ success: false, message: "This post is unavailable." });
    res.json({ success: true, post: postObject(result.rows[0]) });
  } catch (err) {
    console.error("Shared post load error:", err.message);
    res.status(500).json({ success: false, message: "Could not load the shared post." });
  }
});

app.post("/api/posts", authenticate, writeLimiter, async (req, res) => {
  try {
    const body = cleanText(req.body.body, 2000);
    const image = req.body.image || null;
    if (!body && !image) return res.status(400).json({ success: false, message: "Write something or attach an image." });
    if (!validImageData(image)) return res.status(400).json({ success: false, message: "Image must be PNG, JPG, WEBP or GIF and under 2 MB." });
    const result = await pool.query(
      `INSERT INTO posts (user_id, body, image_data) VALUES ($1, $2, $3)
       RETURNING id, body, image_data, created_at`, [req.user.id, body, image]
    );
    const post = result.rows[0];
    const u = (await pool.query("SELECT id, username, display_name, avatar_data FROM users WHERE id = $1", [req.user.id])).rows[0];
    res.status(201).json({ success: true, post: {
      id: post.id, body: post.body, image: post.image_data, createdAt: post.created_at,
      author: { id: u.id, username: u.username, displayName: u.display_name, avatar: u.avatar_data },
      reactionCount: 0, reacted: false, commentCount: 0, shareCount: 0, shared: false
    }});
  } catch (err) {
    console.error("Create post error:", err.message);
    res.status(500).json({ success: false, message: "Could not publish your post." });
  }
});

app.delete("/api/posts/:id", authenticate, writeLimiter, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ success: false, message: "Invalid post ID." });
    const result = await pool.query(
      `UPDATE posts SET is_deleted = TRUE
       WHERE id = $1 AND (user_id = $2 OR EXISTS (SELECT 1 FROM users WHERE id = $2 AND role = 'admin'))
       RETURNING id`, [id, req.user.id]
    );
    if (!result.rowCount) return res.status(404).json({ success: false, message: "Post not found or you cannot delete it." });
    res.json({ success: true, message: "Post deleted." });
  } catch (err) {
    console.error("Delete post error:", err.message);
    res.status(500).json({ success: false, message: "Could not delete post." });
  }
});

// LIKE / UNLIKE
app.post("/api/posts/:id/react", authenticate, writeLimiter, async (req, res) => {
  const client = await pool.connect();
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ success: false, message: "Invalid post ID." });
    await client.query("BEGIN");
    const post = await client.query("SELECT id FROM posts WHERE id = $1 AND is_deleted = FALSE", [id]);
    if (!post.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({ success: false, message: "Post not found." }); }
    const existing = await client.query("SELECT id FROM post_reactions WHERE post_id = $1 AND user_id = $2", [id, req.user.id]);
    let reacted;
    if (existing.rowCount) {
      await client.query("DELETE FROM post_reactions WHERE post_id = $1 AND user_id = $2", [id, req.user.id]);
      reacted = false;
    } else {
      await client.query("INSERT INTO post_reactions (post_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", [id, req.user.id]);
      reacted = true;
    }
    const count = await client.query("SELECT COUNT(*)::int AS count FROM post_reactions WHERE post_id = $1", [id]);
    await client.query("COMMIT");
    res.json({ success: true, reacted, reactionCount: count.rows[0].count });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Reaction error:", err.message);
    res.status(500).json({ success: false, message: "Could not update reaction." });
  } finally { client.release(); }
});

// SHARE: one counted share per Pioneer per post.
app.post("/api/posts/:id/share", authenticate, writeLimiter, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ success: false, message: "Invalid post ID." });
    const post = await pool.query("SELECT id FROM posts WHERE id = $1 AND is_deleted = FALSE", [id]);
    if (!post.rowCount) return res.status(404).json({ success: false, message: "Post not found." });
    await pool.query(
      "INSERT INTO post_shares (post_id, user_id) VALUES ($1, $2) ON CONFLICT (post_id, user_id) DO NOTHING",
      [id, req.user.id]
    );
    const result = await pool.query("SELECT COUNT(*)::int AS count FROM post_shares WHERE post_id = $1", [id]);
    res.json({ success: true, shared: true, shareCount: result.rows[0].count });
  } catch (err) {
    console.error("Share error:", err.message);
    res.status(500).json({ success: false, message: "Could not record this share." });
  }
});

// COMMENTS
app.get("/api/posts/:id/comments", authenticate, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ success: false, message: "Invalid post ID." });
    const result = await pool.query(
      `SELECT c.id, c.body, c.created_at, u.id AS author_id, u.username, u.display_name, u.avatar_data
       FROM post_comments c JOIN users u ON u.id = c.user_id
       WHERE c.post_id = $1 ORDER BY c.id ASC LIMIT 100`, [id]
    );
    res.json({ success: true, comments: result.rows.map(c => ({
      id: c.id, body: c.body, createdAt: c.created_at,
      author: { id: c.author_id, username: c.username, displayName: c.display_name, avatar: c.avatar_data }
    })) });
  } catch (err) {
    console.error("Comments load error:", err.message);
    res.status(500).json({ success: false, message: "Could not load comments." });
  }
});

app.post("/api/posts/:id/comments", authenticate, writeLimiter, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const body = cleanText(req.body.body, 500);
    if (!Number.isSafeInteger(id) || id < 1 || !body) return res.status(400).json({ success: false, message: "A valid post and comment are required." });
    const post = await pool.query("SELECT id FROM posts WHERE id = $1 AND is_deleted = FALSE", [id]);
    if (!post.rowCount) return res.status(404).json({ success: false, message: "Post not found." });
    const result = await pool.query(
      `INSERT INTO post_comments (post_id, user_id, body) VALUES ($1, $2, $3) RETURNING id, body, created_at`,
      [id, req.user.id, body]
    );
    const c = result.rows[0];
    const author = (await pool.query("SELECT id, username, display_name, avatar_data FROM users WHERE id = $1", [req.user.id])).rows[0];
    res.status(201).json({ success: true, comment: {
      id: c.id, body: c.body, createdAt: c.created_at,
      author: { id: author.id, username: author.username, displayName: author.display_name, avatar: author.avatar_data }
    }});
  } catch (err) {
    console.error("Comment create error:", err.message);
    res.status(500).json({ success: false, message: "Could not add comment." });
  }
});

app.use((req, res) => res.status(404).json({ success: false, message: "API endpoint not found." }));
app.use((err, req, res, next) => {
  if (err.message === "Origin not allowed") return res.status(403).json({ success: false, message: "Origin not allowed." });
  console.error("Unhandled API error:", err.message);
  res.status(500).json({ success: false, message: "Unexpected server error." });
});

async function startServer() {
  if (!process.env.DATABASE_URL || !process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32)
    throw new Error("DATABASE_URL and a JWT_SECRET of at least 32 characters are required.");

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, username VARCHAR(24) NOT NULL UNIQUE,
      display_name VARCHAR(50) NOT NULL, email VARCHAR(255) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL, bio VARCHAR(250) NOT NULL DEFAULT '',
      role VARCHAR(10) NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_data TEXT");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS posts (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id),
      body VARCHAR(2000) NOT NULL DEFAULT '', image_data TEXT,
      is_deleted BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS post_comments (
      id BIGSERIAL PRIMARY KEY, post_id BIGINT NOT NULL REFERENCES posts(id),
      user_id BIGINT NOT NULL REFERENCES users(id), body VARCHAR(500) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS post_reactions (
      id BIGSERIAL PRIMARY KEY, post_id BIGINT NOT NULL REFERENCES posts(id),
      user_id BIGINT NOT NULL REFERENCES users(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (post_id, user_id)
    )
  `);
  // Additive migration only: preserves all existing accounts and content.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS post_shares (
      id BIGSERIAL PRIMARY KEY,
      post_id BIGINT NOT NULL REFERENCES posts(id),
      user_id BIGINT NOT NULL REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (post_id, user_id)
    )
  `);
  await pool.query("CREATE INDEX IF NOT EXISTS idx_posts_feed ON posts (id DESC) WHERE is_deleted = FALSE");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_comments_post ON post_comments (post_id, id)");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_reactions_post ON post_reactions (post_id)");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_shares_post ON post_shares (post_id)");

  console.log("PostgreSQL connected. AMT Pioneer Hub schema ready.");
  const PORT = process.env.PORT || 10000;
  app.listen(PORT, "0.0.0.0", () => console.log(`AMT Pioneer Hub API running on port ${PORT}`));
}
startServer().catch(err => { console.error("Server startup failed:", err.message); process.exit(1); });
