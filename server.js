const express = require("express");
const http = require("http");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { Server } = require("socket.io");
const { AccessToken, RoomServiceClient } = require("livekit-server-sdk");
require("dotenv").config();

const app = express();
const httpServer = http.createServer(app);
app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(express.json({ limit: "20mb" }));

const allowedOrigins = (process.env.FRONTEND_URL || "https://amtpioneerhub.github.io")
  .split(",").map(v => v.trim()).filter(Boolean);
const corsOptions = {
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("Origin not allowed"));
  }
};
app.use(cors(corsOptions));

const io = new Server(httpServer, {
  cors: {
    origin: allowedOrigins,
    methods: ["GET", "POST"],
    credentials: true
  },
  maxHttpBufferSize: 1e6
});

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false } : undefined,
  max: 5, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000
});
pool.on("error", err => console.error("PostgreSQL pool error:", err.message));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
const writeLimiter = rateLimit({ windowMs: 60 * 1000, limit: 40, standardHeaders: true, legacyHeaders: false });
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
function validImageData(value, maxBytes = 5 * 1024 * 1024) {
  if (value == null || value === "") return true;
  if (typeof value !== "string") return false;
  if (!/^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(value)) return false;
  const base64 = value.slice(value.indexOf(",") + 1);
  return Buffer.from(base64, "base64").length <= maxBytes;
}
function publicUser(row) {
  return {
    id: row.id, username: row.username, displayName: row.display_name,
    email: row.email, bio: row.bio || "", avatar: row.avatar_data || null,
    cover: row.cover_data || null, role: row.role, createdAt: row.created_at
  };
}
function safeProfile(row) {
  return {
    id: row.id, username: row.username, displayName: row.display_name,
    bio: row.bio || "", avatar: row.avatar_data || null,
    cover: row.cover_data || null, createdAt: row.created_at
  };
}
function postObject(row) {
  return {
    id: row.id, body: row.body, image: row.image_data,
    images: Array.isArray(row.images_data) && row.images_data.length ? row.images_data : (row.image_data ? [row.image_data] : []),
    createdAt: row.created_at,
    author: { id: row.author_id, username: row.username, displayName: row.display_name, avatar: row.avatar_data },
    reactionCount: row.reaction_count || 0, reacted: Boolean(row.reacted),
    commentCount: row.comment_count || 0, shareCount: row.share_count || 0,
    shared: Boolean(row.shared)
  };
}
const POST_SELECT = `
  SELECT p.id, p.body, p.image_data, p.images_data, p.created_at,
    u.id AS author_id, u.username, u.display_name, u.avatar_data,
    (SELECT COUNT(*)::int FROM post_reactions r WHERE r.post_id = p.id) AS reaction_count,
    EXISTS(SELECT 1 FROM post_reactions r WHERE r.post_id = p.id AND r.user_id = $1) AS reacted,
    (SELECT COUNT(*)::int FROM post_comments c WHERE c.post_id = p.id) AS comment_count,
    (SELECT COUNT(*)::int FROM post_shares s WHERE s.post_id = p.id) AS share_count,
    EXISTS(SELECT 1 FROM post_shares s WHERE s.post_id = p.id AND s.user_id = $1) AS shared
  FROM posts p JOIN users u ON u.id = p.user_id
`;
async function userById(id) {
  const r = await pool.query(
    "SELECT id, username, display_name, email, bio, avatar_data, cover_data, role, created_at FROM users WHERE id=$1",
    [id]
  );
  return r.rows[0] || null;
}
async function isConversationMember(conversationId, userId) {
  const r = await pool.query(
    "SELECT 1 FROM conversation_members WHERE conversation_id=$1 AND user_id=$2",
    [conversationId, userId]
  );
  return r.rowCount > 0;
}
function liveKitReady() {
  return Boolean(process.env.LIVEKIT_URL && process.env.LIVEKIT_API_KEY && process.env.LIVEKIT_API_SECRET);
}
function liveKitHost() {
  return (process.env.LIVEKIT_URL || "").replace(/^wss:/, "https:").replace(/^ws:/, "http:");
}

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ success: true, service: "AMT Pioneer Hub API", database: "connected", liveKitConfigured: liveKitReady(), time: new Date().toISOString() });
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
       RETURNING id, username, display_name, email, bio, avatar_data, cover_data, role, created_at`,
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
      `SELECT id, username, display_name, email, password_hash, bio, avatar_data, cover_data, role, created_at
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
    const user = await userById(req.user.id);
    if (!user) return res.status(404).json({ success: false, message: "Member not found." });
    res.json({ success: true, user: publicUser(user) });
  } catch (err) {
    console.error("Profile load error:", err.message);
    res.status(500).json({ success: false, message: "Could not load member profile." });
  }
});

// PROFILE + PUBLIC MEMBER SEARCH
app.patch("/api/users/me", authenticate, writeLimiter, async (req, res) => {
  try {
    const displayName = cleanText(req.body.displayName, 50);
    const bio = cleanText(req.body.bio, 250);
    const avatar = req.body.avatar == null ? null : req.body.avatar;
    const cover = req.body.cover == null ? null : req.body.cover;
    if (displayName.length < 2) return res.status(400).json({ success: false, message: "Display name must be 2-50 characters." });
    if (!validImageData(avatar) || !validImageData(cover)) return res.status(400).json({ success: false, message: "Images must be PNG, JPG, WEBP or GIF and under 5 MB each." });
    const result = await pool.query(
      `UPDATE users SET display_name=$1, bio=$2,
       avatar_data=COALESCE($3, avatar_data), cover_data=COALESCE($4, cover_data)
       WHERE id=$5
       RETURNING id, username, display_name, email, bio, avatar_data, cover_data, role, created_at`,
      [displayName, bio, avatar, cover, req.user.id]
    );
    if (!result.rows[0]) return res.status(404).json({ success: false, message: "Member not found." });
    res.json({ success: true, user: publicUser(result.rows[0]) });
  } catch (err) {
    console.error("Profile update error:", err.message);
    res.status(500).json({ success: false, message: "Could not update profile." });
  }
});
app.get("/api/users/search", authenticate, async (req, res) => {
  try {
    const q = cleanText(req.query.q, 40);
    if (q.length < 2) return res.json({ success: true, users: [] });
    const r = await pool.query(
      `SELECT id, username, display_name, bio, avatar_data, cover_data, created_at
       FROM users WHERE id<>$1 AND (username ILIKE $2 OR display_name ILIKE $2)
       ORDER BY username LIMIT 20`, [req.user.id, `%${q}%`]
    );
    res.json({ success: true, users: r.rows.map(safeProfile) });
  } catch (err) {
    console.error("User search:", err.message);
    res.status(500).json({ success: false, message: "Could not search members." });
  }
});
app.get("/api/users/:username", authenticate, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT id, username, display_name, bio, avatar_data, cover_data, created_at
       FROM users WHERE username=$1 LIMIT 1`, [cleanText(req.params.username, 24).toLowerCase()]
    );
    if (!r.rows[0]) return res.status(404).json({ success: false, message: "Pioneer not found." });
    res.json({ success: true, user: safeProfile(r.rows[0]) });
  } catch (err) {
    console.error("Public profile:", err.message);
    res.status(500).json({ success: false, message: "Could not load profile." });
  }
});

// FEED (existing routes retained)
app.get("/api/posts", authenticate, async (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 50);
    const before = req.query.before ? Number(req.query.before) : null;
    const params = [req.user.id, limit];
    let cursorSql = "";
    if (Number.isSafeInteger(before) && before > 0) { params.push(before); cursorSql = "AND p.id < $3"; }
    const result = await pool.query(`${POST_SELECT} WHERE p.is_deleted=FALSE ${cursorSql} ORDER BY p.id DESC LIMIT $2`, params);
    res.json({ success: true, posts: result.rows.map(postObject) });
  } catch (err) {
    console.error("Feed error:", err.message);
    res.status(500).json({ success: false, message: "Could not load the community feed." });
  }
});
app.get("/api/posts/:id", authenticate, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ success: false, message: "Invalid post ID." });
    const result = await pool.query(`${POST_SELECT} WHERE p.id=$2 AND p.is_deleted=FALSE LIMIT 1`, [req.user.id, id]);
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
    // Accept the new images[] format and the old image field for compatibility.
    const images = Array.isArray(req.body.images)
      ? req.body.images
      : (req.body.image ? [req.body.image] : []);
    if (images.length > 10) return res.status(400).json({ success:false, message:"You can attach up to 10 photos in one post." });
    if (!body && !images.length) return res.status(400).json({ success: false, message: "Write something or attach photos." });
    if (!images.every(img => validImageData(img, 5 * 1024 * 1024)))
      return res.status(400).json({ success:false, message:"Each photo must be PNG, JPG, WEBP or GIF and 5 MB or smaller." });
    const imageBytes = Buffer.byteLength(JSON.stringify(images), "utf8");
    if (imageBytes > 15 * 1024 * 1024)
      return res.status(413).json({ success:false, message:"The combined photos are too large. Please select fewer photos or smaller images (15 MB total after compression)." });
    const legacyImage = images[0] || null;
    const result = await pool.query(
      `INSERT INTO posts (user_id, body, image_data, images_data)
       VALUES ($1,$2,$3,$4::jsonb)
       RETURNING id, body, image_data, images_data, created_at`,
      [req.user.id, body, legacyImage, JSON.stringify(images)]
    );
    const u = await userById(req.user.id), p = result.rows[0];
    res.status(201).json({ success: true, post: {
      id:p.id, body:p.body, image:p.image_data, images:p.images_data || images, createdAt:p.created_at,
      author:{id:u.id,username:u.username,displayName:u.display_name,avatar:u.avatar_data},
      reactionCount:0,reacted:false,commentCount:0,shareCount:0,shared:false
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
    const r = await pool.query(
      `UPDATE posts SET is_deleted=TRUE WHERE id=$1 AND
       (user_id=$2 OR EXISTS(SELECT 1 FROM users WHERE id=$2 AND role='admin')) RETURNING id`,
      [id, req.user.id]
    );
    if (!r.rowCount) return res.status(404).json({ success: false, message: "Post not found or you cannot delete it." });
    res.json({ success: true, message: "Post deleted." });
  } catch (err) {
    console.error("Delete post:", err.message);
    res.status(500).json({ success: false, message: "Could not delete post." });
  }
});
app.post("/api/posts/:id/react", authenticate, writeLimiter, async (req, res) => {
  const client = await pool.connect();
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ success:false,message:"Invalid post ID." });
    await client.query("BEGIN");
    const post = await client.query("SELECT id FROM posts WHERE id=$1 AND is_deleted=FALSE",[id]);
    if (!post.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({success:false,message:"Post not found."}); }
    const existing = await client.query("SELECT id FROM post_reactions WHERE post_id=$1 AND user_id=$2",[id,req.user.id]);
    let reacted;
    if (existing.rowCount) { await client.query("DELETE FROM post_reactions WHERE post_id=$1 AND user_id=$2",[id,req.user.id]); reacted=false; }
    else { await client.query("INSERT INTO post_reactions(post_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[id,req.user.id]); reacted=true; }
    const count=await client.query("SELECT COUNT(*)::int AS count FROM post_reactions WHERE post_id=$1",[id]);
    await client.query("COMMIT");
    res.json({success:true,reacted,reactionCount:count.rows[0].count});
  } catch(err) { await client.query("ROLLBACK").catch(()=>{}); console.error("Reaction:",err.message); res.status(500).json({success:false,message:"Could not update reaction."}); }
  finally { client.release(); }
});
app.post("/api/posts/:id/share", authenticate, writeLimiter, async (req, res) => {
  try {
    const id=Number(req.params.id);
    if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({success:false,message:"Invalid post ID."});
    const p=await pool.query("SELECT id FROM posts WHERE id=$1 AND is_deleted=FALSE",[id]);
    if(!p.rowCount)return res.status(404).json({success:false,message:"Post not found."});
    await pool.query("INSERT INTO post_shares(post_id,user_id) VALUES($1,$2) ON CONFLICT(post_id,user_id) DO NOTHING",[id,req.user.id]);
    const c=await pool.query("SELECT COUNT(*)::int AS count FROM post_shares WHERE post_id=$1",[id]);
    res.json({success:true,shared:true,shareCount:c.rows[0].count});
  } catch(err){console.error("Share:",err.message);res.status(500).json({success:false,message:"Could not record this share."});}
});
app.get("/api/posts/:id/comments", authenticate, async (req,res)=>{
  try{
    const id=Number(req.params.id);
    if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({success:false,message:"Invalid post ID."});
    const r=await pool.query(
      `SELECT c.id,c.body,c.created_at,u.id AS author_id,u.username,u.display_name,u.avatar_data
       FROM post_comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=$1 ORDER BY c.id ASC LIMIT 100`,[id]);
    res.json({success:true,comments:r.rows.map(c=>({id:c.id,body:c.body,createdAt:c.created_at,author:{id:c.author_id,username:c.username,displayName:c.display_name,avatar:c.avatar_data}}))});
  }catch(err){console.error("Comments:",err.message);res.status(500).json({success:false,message:"Could not load comments."});}
});
app.post("/api/posts/:id/comments", authenticate, writeLimiter, async (req,res)=>{
  try{
    const id=Number(req.params.id),body=cleanText(req.body.body,500);
    if(!Number.isSafeInteger(id)||id<1||!body)return res.status(400).json({success:false,message:"A valid post and comment are required."});
    const p=await pool.query("SELECT id FROM posts WHERE id=$1 AND is_deleted=FALSE",[id]);
    if(!p.rowCount)return res.status(404).json({success:false,message:"Post not found."});
    const r=await pool.query("INSERT INTO post_comments(post_id,user_id,body) VALUES($1,$2,$3) RETURNING id,body,created_at",[id,req.user.id,body]);
    const u=await userById(req.user.id),c=r.rows[0];
    res.status(201).json({success:true,comment:{id:c.id,body:c.body,createdAt:c.created_at,author:{id:u.id,username:u.username,displayName:u.display_name,avatar:u.avatar_data}}});
  }catch(err){console.error("Comment create:",err.message);res.status(500).json({success:false,message:"Could not add comment."});}
});

// MESSENGER
app.get("/api/conversations", authenticate, async (req,res)=>{
  try{
    const r=await pool.query(
      `SELECT c.id,c.updated_at,
       (SELECT json_build_object('id',u.id,'username',u.username,'displayName',u.display_name,'avatar',u.avatar_data)
        FROM conversation_members cm2 JOIN users u ON u.id=cm2.user_id
        WHERE cm2.conversation_id=c.id AND cm2.user_id<>$1 LIMIT 1) AS peer,
       (SELECT body FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_message,
       (SELECT created_at FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_message_at
       FROM conversations c JOIN conversation_members cm ON cm.conversation_id=c.id
       WHERE cm.user_id=$1 ORDER BY c.updated_at DESC LIMIT 100`,[req.user.id]);
    res.json({success:true,conversations:r.rows});
  }catch(err){console.error("Conversation list:",err.message);res.status(500).json({success:false,message:"Could not load messages."});}
});
app.post("/api/conversations", authenticate, writeLimiter, async (req,res)=>{
  const peerId=Number(req.body.userId);
  if(!Number.isSafeInteger(peerId)||peerId<1||peerId===Number(req.user.id))return res.status(400).json({success:false,message:"Choose a valid Pioneer."});
  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    const peer=await client.query("SELECT id FROM users WHERE id=$1",[peerId]);
    if(!peer.rowCount){await client.query("ROLLBACK");return res.status(404).json({success:false,message:"Pioneer not found."});}
    const found=await client.query(
      `SELECT c.id FROM conversations c
       JOIN conversation_members a ON a.conversation_id=c.id AND a.user_id=$1
       JOIN conversation_members b ON b.conversation_id=c.id AND b.user_id=$2
       WHERE (SELECT COUNT(*) FROM conversation_members x WHERE x.conversation_id=c.id)=2 LIMIT 1`,
      [req.user.id,peerId]);
    let conversationId;
    if(found.rowCount)conversationId=found.rows[0].id;
    else{
      const c=await client.query("INSERT INTO conversations DEFAULT VALUES RETURNING id");
      conversationId=c.rows[0].id;
      await client.query("INSERT INTO conversation_members(conversation_id,user_id) VALUES($1,$2),($1,$3)",[conversationId,req.user.id,peerId]);
    }
    await client.query("COMMIT");
    res.status(201).json({success:true,conversationId});
  }catch(err){await client.query("ROLLBACK").catch(()=>{});console.error("Create conversation:",err.message);res.status(500).json({success:false,message:"Could not start conversation."});}
  finally{client.release();}
});
app.get("/api/conversations/:id/messages", authenticate, async (req,res)=>{
  try{
    const id=Number(req.params.id);
    if(!Number.isSafeInteger(id)||id<1||!(await isConversationMember(id,req.user.id)))return res.status(403).json({success:false,message:"Conversation access denied."});
    const r=await pool.query(
      `SELECT m.id,m.body,m.created_at,u.id AS user_id,u.username,u.display_name,u.avatar_data
       FROM messages m JOIN users u ON u.id=m.sender_id
       WHERE m.conversation_id=$1 ORDER BY m.id DESC LIMIT 100`,[id]);
    res.json({success:true,messages:r.rows.reverse().map(m=>({id:m.id,body:m.body,createdAt:m.created_at,sender:{id:m.user_id,username:m.username,displayName:m.display_name,avatar:m.avatar_data}}))});
  }catch(err){console.error("Messages load:",err.message);res.status(500).json({success:false,message:"Could not load conversation."});}
});
app.post("/api/conversations/:id/messages", authenticate, writeLimiter, async (req,res)=>{
  try{
    const id=Number(req.params.id),body=cleanText(req.body.body,2000);
    if(!Number.isSafeInteger(id)||id<1||!body)return res.status(400).json({success:false,message:"Message cannot be empty."});
    if(!(await isConversationMember(id,req.user.id)))return res.status(403).json({success:false,message:"Conversation access denied."});
    const r=await pool.query(
      `INSERT INTO messages(conversation_id,sender_id,body) VALUES($1,$2,$3) RETURNING id,body,created_at`,
      [id,req.user.id,body]);
    await pool.query("UPDATE conversations SET updated_at=NOW() WHERE id=$1",[id]);
    const u=await userById(req.user.id),m=r.rows[0];
    const message={id:m.id,body:m.body,createdAt:m.created_at,sender:{id:u.id,username:u.username,displayName:u.display_name,avatar:u.avatar_data}};
    io.to(`conversation:${id}`).emit("message:new",{conversationId:id,message});
    res.status(201).json({success:true,message});
  }catch(err){console.error("Send message:",err.message);res.status(500).json({success:false,message:"Could not send message."});}
});

// LIVE STREAMING - one broadcaster per room/session; multiple independent sessions are allowed.
app.get("/api/live", authenticate, async (req,res)=>{
  try{
    const r=await pool.query(
      `SELECT l.id,l.title,l.room_name,l.created_at,u.id AS host_id,u.username,u.display_name,u.avatar_data
       FROM live_sessions l JOIN users u ON u.id=l.host_user_id
       WHERE l.status='active' ORDER BY l.created_at DESC LIMIT 30`);
    res.json({success:true,live:r.rows.map(x=>({id:x.id,title:x.title,roomName:x.room_name,createdAt:x.created_at,host:{id:x.host_id,username:x.username,displayName:x.display_name,avatar:x.avatar_data}}))});
  }catch(err){console.error("Live list:",err.message);res.status(500).json({success:false,message:"Could not load live sessions."});}
});
app.post("/api/live/start", authenticate, writeLimiter, async (req,res)=>{
  if(!liveKitReady())return res.status(503).json({success:false,message:"Live streaming is not configured on the server yet."});
  const title=cleanText(req.body.title,100)||"AMT Pioneer Live";
  const roomName=`amt-live-${req.user.id}-${Date.now()}`;
  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    const r=await client.query(
      "INSERT INTO live_sessions(host_user_id,title,room_name,status) VALUES($1,$2,$3,'active') RETURNING id,title,room_name,created_at",
      [req.user.id,title,roomName]);
    await client.query("COMMIT");
    const user=await userById(req.user.id);
    res.status(201).json({success:true,live:{id:r.rows[0].id,title:r.rows[0].title,roomName:r.rows[0].room_name,createdAt:r.rows[0].created_at,host:safeProfile(user)}});
  }catch(err){await client.query("ROLLBACK").catch(()=>{});console.error("Start live:",err.message);res.status(500).json({success:false,message:"Could not start live session."});}
  finally{client.release();}
});
app.post("/api/live/:id/token", authenticate, writeLimiter, async (req,res)=>{
  try{
    if(!liveKitReady())return res.status(503).json({success:false,message:"Live streaming is not configured."});
    const id=Number(req.params.id);
    const r=await pool.query("SELECT id,host_user_id,room_name,status FROM live_sessions WHERE id=$1",[id]);
    const live=r.rows[0];
    if(!live||live.status!=="active")return res.status(404).json({success:false,message:"Live session is no longer active."});
    const isHost=String(live.host_user_id)===String(req.user.id);
    const identity=`pioneer-${req.user.id}`;
    const user=await userById(req.user.id);
    const at=new AccessToken(process.env.LIVEKIT_API_KEY,process.env.LIVEKIT_API_SECRET,{
      identity,name:user.display_name,ttl:"2h"
    });
    at.addGrant({roomJoin:true,room:live.room_name,canPublish:isHost,canSubscribe:true,canPublishData:true});
    const token=await at.toJwt();
    res.json({success:true,serverUrl:process.env.LIVEKIT_URL,token,role:isHost?"host":"viewer",roomName:live.room_name});
  }catch(err){console.error("Live token:",err.message);res.status(500).json({success:false,message:"Could not create live connection."});}
});
app.post("/api/live/:id/end", authenticate, async (req,res)=>{
  try{
    const id=Number(req.params.id);
    const r=await pool.query(
      "UPDATE live_sessions SET status='ended',ended_at=NOW() WHERE id=$1 AND host_user_id=$2 AND status='active' RETURNING room_name",
      [id,req.user.id]);
    if(!r.rowCount)return res.status(404).json({success:false,message:"Live session not found or you are not its host."});
    if(liveKitReady()){
      try{
        const roomService=new RoomServiceClient(liveKitHost(),process.env.LIVEKIT_API_KEY,process.env.LIVEKIT_API_SECRET);
        await roomService.deleteRoom(r.rows[0].room_name);
      }catch(e){console.warn("LiveKit room cleanup:",e.message);}
    }
    io.to(`live:${id}`).emit("live:ended",{liveId:id});
    res.json({success:true,message:"Live session ended."});
  }catch(err){console.error("End live:",err.message);res.status(500).json({success:false,message:"Could not end live session."});}
});
app.get("/api/live/:id/comments", authenticate, async (req,res)=>{
  try{
    const id=Number(req.params.id);
    const r=await pool.query(
      `SELECT c.id,c.body,c.created_at,u.id AS user_id,u.username,u.display_name
       FROM live_comments c JOIN users u ON u.id=c.user_id
       WHERE c.live_id=$1 ORDER BY c.id DESC LIMIT 60`,[id]);
    res.json({success:true,comments:r.rows.reverse().map(c=>({id:c.id,body:c.body,createdAt:c.created_at,user:{id:c.user_id,username:c.username,displayName:c.display_name}}))});
  }catch(err){console.error("Live comments:",err.message);res.status(500).json({success:false,message:"Could not load live chat."});}
});
app.post("/api/live/:id/comments", authenticate, writeLimiter, async (req,res)=>{
  try{
    const id=Number(req.params.id),body=cleanText(req.body.body,400);
    if(!Number.isSafeInteger(id)||id<1||!body)return res.status(400).json({success:false,message:"Write a live comment first."});
    const active=await pool.query("SELECT id FROM live_sessions WHERE id=$1 AND status='active'",[id]);
    if(!active.rowCount)return res.status(404).json({success:false,message:"Live session has ended."});
    const r=await pool.query("INSERT INTO live_comments(live_id,user_id,body) VALUES($1,$2,$3) RETURNING id,body,created_at",[id,req.user.id,body]);
    const u=await userById(req.user.id),c=r.rows[0];
    const comment={id:c.id,body:c.body,createdAt:c.created_at,user:{id:u.id,username:u.username,displayName:u.display_name}};
    io.to(`live:${id}`).emit("live:comment",comment);
    res.status(201).json({success:true,comment});
  }catch(err){console.error("Live comment send:",err.message);res.status(500).json({success:false,message:"Could not send live comment."});}
});

// Socket.IO auth and private room membership.
io.use((socket,next)=>{
  try{
    const raw=socket.handshake.auth && socket.handshake.auth.token;
    if(!raw)return next(new Error("Authentication required"));
    socket.user=jwt.verify(raw,process.env.JWT_SECRET);
    next();
  }catch{next(new Error("Invalid session"));}
});
io.on("connection",socket=>{
  const userId=String(socket.user.id);
  socket.join(`user:${userId}`);
  socket.on("conversation:join",async({conversationId}={})=>{
    const id=Number(conversationId);
    if(Number.isSafeInteger(id)&&id>0&&await isConversationMember(id,userId))socket.join(`conversation:${id}`);
  });
  socket.on("live:join",async({liveId}={})=>{
    const id=Number(liveId);
    if(!Number.isSafeInteger(id)||id<1)return;
    const r=await pool.query("SELECT id FROM live_sessions WHERE id=$1 AND status='active'",[id]);
    if(r.rowCount)socket.join(`live:${id}`);
  });
  socket.on("live:reaction",async({liveId,reaction}={})=>{
    const id=Number(liveId);
    if(!Number.isSafeInteger(id)||id<1||!["like","heart"].includes(reaction))return;
    if(!socket.rooms.has(`live:${id}`))return;
    try{
      const active=await pool.query("SELECT id FROM live_sessions WHERE id=$1 AND status='active'",[id]);
      if(!active.rowCount)return;
      io.to(`live:${id}`).emit("live:reaction",{liveId:id,reaction,username:cleanText(socket.user.username,24)});
    }catch(err){console.error("Live reaction:",err.message);}
  });
  socket.on("live:leave",({liveId}={})=>{const id=Number(liveId);if(Number.isSafeInteger(id))socket.leave(`live:${id}`);});
});

app.use((req,res)=>res.status(404).json({success:false,message:"API endpoint not found."}));
app.use((err,req,res,next)=>{
  if(err.message==="Origin not allowed")return res.status(403).json({success:false,message:"Origin not allowed."});
  if(err.type==="entity.too.large")return res.status(413).json({success:false,message:"Upload is too large. Please use a smaller image."});
  console.error("Unhandled API error:",err.message);
  res.status(500).json({success:false,message:"Unexpected server error."});
});

async function startServer(){
  if(!process.env.DATABASE_URL||!process.env.JWT_SECRET||process.env.JWT_SECRET.length<32)
    throw new Error("DATABASE_URL and a JWT_SECRET of at least 32 characters are required.");

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, username VARCHAR(24) NOT NULL UNIQUE,
      display_name VARCHAR(50) NOT NULL, email VARCHAR(255) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL, bio VARCHAR(250) NOT NULL DEFAULT '',
      role VARCHAR(10) NOT NULL DEFAULT 'member' CHECK(role IN ('member','admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
  await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_data TEXT");
  await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS cover_data TEXT");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS posts (
      id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id),
      body VARCHAR(2000) NOT NULL DEFAULT '',image_data TEXT,images_data JSONB NOT NULL DEFAULT '[]'::jsonb,
      is_deleted BOOLEAN NOT NULL DEFAULT FALSE,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS post_comments (
      id BIGSERIAL PRIMARY KEY,post_id BIGINT NOT NULL REFERENCES posts(id),
      user_id BIGINT NOT NULL REFERENCES users(id),body VARCHAR(500) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS post_reactions (
      id BIGSERIAL PRIMARY KEY,post_id BIGINT NOT NULL REFERENCES posts(id),
      user_id BIGINT NOT NULL REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(post_id,user_id)
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS post_shares (
      id BIGSERIAL PRIMARY KEY,post_id BIGINT NOT NULL REFERENCES posts(id),
      user_id BIGINT NOT NULL REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(post_id,user_id)
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS conversations (
      id BIGSERIAL PRIMARY KEY,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS conversation_members (
      conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(conversation_id,user_id)
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
      sender_id BIGINT NOT NULL REFERENCES users(id),body VARCHAR(2000) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS live_sessions (
      id BIGSERIAL PRIMARY KEY,host_user_id BIGINT NOT NULL REFERENCES users(id),
      title VARCHAR(100) NOT NULL,room_name VARCHAR(150) NOT NULL UNIQUE,
      status VARCHAR(10) NOT NULL DEFAULT 'active' CHECK(status IN ('active','ended')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),ended_at TIMESTAMPTZ
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS live_comments (
      id BIGSERIAL PRIMARY KEY,live_id BIGINT NOT NULL REFERENCES live_sessions(id) ON DELETE CASCADE,
      user_id BIGINT NOT NULL REFERENCES users(id),body VARCHAR(400) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
  await pool.query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS images_data JSONB NOT NULL DEFAULT '[]'::jsonb");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_posts_feed ON posts(id DESC) WHERE is_deleted=FALSE");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_comments_post ON post_comments(post_id,id)");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_reactions_post ON post_reactions(post_id)");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_shares_post ON post_shares(post_id)");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_conversation_members_user ON conversation_members(user_id,conversation_id)");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id,id DESC)");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_live_active ON live_sessions(status,created_at DESC)");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_live_comments ON live_comments(live_id,id DESC)");

  console.log("PostgreSQL connected. AMT Pioneer Hub V2 schema ready.");
  const PORT=process.env.PORT||10000;
  httpServer.listen(PORT,"0.0.0.0",()=>console.log(`AMT Pioneer Hub API running on port ${PORT}`));
}
startServer().catch(err=>{console.error("Server startup failed:",err.message);process.exit(1);});
