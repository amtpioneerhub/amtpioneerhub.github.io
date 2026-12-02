
const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
require("dotenv").config();

const app = express();

// Render reverse proxy configuration
app.set("trust proxy", 1);

app.use(helmet());
app.use(express.json({ limit: "20kb" }));

const allowedOrigins = (
  process.env.FRONTEND_URL ||
  "https://amtpioneerhub.github.io"
).split(",").map(origin => origin.trim());

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    callback(new Error("Origin not allowed"));
  }
}));

app.use("/api/auth", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false
}));

// NEON POSTGRESQL CONNECTION
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: {
    rejectUnauthorized: false
  },
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

pool.on("error", error => {
  console.error("PostgreSQL pool error:", error.message);
});

// JWT AUTHENTICATION
function createToken(user) {
  return jwt.sign(
    {
      id: String(user.id),
      username: user.username
    },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({
      success: false,
      message: "Please log in first."
    });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired session."
    });
  }
}

// HEALTH CHECK
app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      success: true,
      service: "AMT Pioneer Hub API",
      database: "connected",
      time: new Date().toISOString()
    });
  } catch (error) {
    console.error("Health check error:", error.message);

    res.status(503).json({
      success: false,
      service: "AMT Pioneer Hub API",
      database: "disconnected"
    });
  }
});

// REGISTER
app.post("/api/auth/register", async (req, res) => {
  try {
    let { username, displayName, email, password } = req.body;

    username = String(username || "").trim().toLowerCase();
    displayName = String(displayName || "").trim();
    email = String(email || "").trim().toLowerCase();

    if (
      !/^[a-z0-9_]{3,24}$/.test(username) ||
      displayName.length < 2 ||
      displayName.length > 50 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      typeof password !== "string" ||
      password.length < 8 ||
      password.length > 72
    ) {
      return res.status(400).json({
        success: false,
        message: "Check your details. Password must be 8-72 characters."
      });
    }

    const existing = await pool.query(
      "SELECT id FROM users WHERE email = $1 OR username = $2 LIMIT 1",
      [email, username]
    );

    if (existing.rows.length > 0) {
      return res.status(409).json({
        success: false,
        message: "Email or username is already registered."
      });
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users
       (username, display_name, email, password_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, username, display_name, email, role, created_at`,
      [username, displayName, email, hashedPassword]
    );

    const user = result.rows[0];
    const token = createToken({
      id: user.id,
      username: user.username
    });

    res.status(201).json({
      success: true,
      message: "Welcome to AMT Pioneer Hub!",
      token,
      user: {
        id: user.id,
        username: user.username,
        displayName: user.display_name,
        email: user.email,
        role: user.role
      }
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "Email or username is already registered."
      });
    }

    console.error("Registration error:", error.message);
    res.status(500).json({
      success: false,
      message: "Registration failed. Please try again."
    });
  }
});

// LOGIN
app.post("/api/auth/login", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim().toLowerCase();
    const password = req.body.password;

    if (!email || typeof password !== "string") {
      return res.status(400).json({
        success: false,
        message: "Email and password are required."
      });
    }

    const result = await pool.query(
      `SELECT id, username, display_name, email, password_hash, role
       FROM users
       WHERE email = $1
       LIMIT 1`,
      [email]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({
        success: false,
        message: "Incorrect email or password."
      });
    }

    const token = createToken({
      id: user.id,
      username: user.username
    });

    res.json({
      success: true,
      message: "Login successful.",
      token,
      user: {
        id: user.id,
        username: user.username,
        displayName: user.display_name,
        email: user.email,
        role: user.role
      }
    });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({
      success: false,
      message: "Login failed. Please try again."
    });
  }
});

// CURRENT MEMBER
app.get("/api/auth/me", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, display_name, email, bio, role, created_at
       FROM users
       WHERE id = $1
       LIMIT 1`,
      [req.user.id]
    );

    const user = result.rows[0];

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "Member not found."
      });
    }

    res.json({
      success: true,
      user: {
        id: user.id,
        username: user.username,
        displayName: user.display_name,
        email: user.email,
        bio: user.bio,
        role: user.role,
        createdAt: user.created_at
      }
    });
  } catch (error) {
    console.error("Profile error:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not load member profile."
    });
  }
});

// UNKNOWN ROUTE
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API endpoint not found."
  });
});

// START SERVER
async function startServer() {
  if (!process.env.DATABASE_URL || !process.env.JWT_SECRET) {
    throw new Error("DATABASE_URL and JWT_SECRET are required.");
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(24) NOT NULL UNIQUE,
      display_name VARCHAR(50) NOT NULL,
      email VARCHAR(255) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      bio VARCHAR(250) NOT NULL DEFAULT '',
      role VARCHAR(10) NOT NULL DEFAULT 'member'
        CHECK (role IN ('member', 'admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  console.log("Neon PostgreSQL connected successfully.");

  const PORT = process.env.PORT || 10000;

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`AMT Pioneer Hub API running on port ${PORT}`);
  });
}

startServer().catch(error => {
  console.error("Server startup failed:", error.message);
  process.exit(1);
});
