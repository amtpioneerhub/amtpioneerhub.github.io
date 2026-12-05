AMT PIONEER HUB — NOTIFICATIONS BACKEND PATCH

IMPORTANT: This is an ADD-ON patch for the exact server.js you pasted in chat. It is NOT a replacement server.js. Keep your current server.js and add these sections at the marked locations. This migration creates one new table only; it does not delete or rewrite existing records.

1) ADD THIS HELPER after the existing isConversationMember() function:

async function createNotification({ recipientId, actorId, type, message, postId = null, conversationId = null, liveId = null }) {
  if (!recipientId || !actorId || String(recipientId) === String(actorId)) return null;
  const result = await pool.query(
    `INSERT INTO notifications
      (recipient_user_id, actor_user_id, type, message, post_id, conversation_id, live_id)
     VALUES ($1,$2,$3,$4,$5,$6,$7)
     RETURNING id, type, message, post_id, conversation_id, live_id, is_read, created_at`,
    [recipientId, actorId, type, cleanText(message, 250), postId, conversationId, liveId]
  );
  const row = result.rows[0];
  io.to(`user:${recipientId}`).emit("notification:new", {
    id: row.id, type: row.type, message: row.message,
    postId: row.post_id, conversationId: row.conversation_id,
    liveId: row.live_id, isRead: row.is_read, createdAt: row.created_at
  });
  return row;
}

2) ADD THESE ROUTES after the Messenger routes (after POST /api/conversations/:id/messages is a good place):

// NOTIFICATIONS
app.get("/api/notifications", authenticate, async (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 30, 1), 100);
    const r = await pool.query(
      `SELECT n.id,n.type,n.message,n.post_id,n.conversation_id,n.live_id,
              n.is_read,n.created_at,
              u.id AS actor_id,u.username AS actor_username,
              u.display_name AS actor_display_name,u.avatar_data AS actor_avatar
       FROM notifications n
       JOIN users u ON u.id=n.actor_user_id
       WHERE n.recipient_user_id=$1
       ORDER BY n.id DESC LIMIT $2`, [req.user.id, limit]
    );
    const count = await pool.query(
      "SELECT COUNT(*)::int AS count FROM notifications WHERE recipient_user_id=$1 AND is_read=FALSE",
      [req.user.id]
    );
    res.json({ success:true, unreadCount:count.rows[0].count, notifications:r.rows.map(n => ({
      id:n.id, type:n.type, message:n.message, postId:n.post_id,
      conversationId:n.conversation_id, liveId:n.live_id,
      isRead:Boolean(n.is_read), createdAt:n.created_at,
      actor:{id:n.actor_id,username:n.actor_username,displayName:n.actor_display_name,avatar:n.actor_avatar}
    })) });
  } catch (err) {
    console.error("Notifications load:", err.message);
    res.status(500).json({ success:false, message:"Could not load notifications." });
  }
});
app.post("/api/notifications/:id/read", authenticate, async (req,res) => {
  try {
    const id=Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({success:false,message:"Invalid notification ID."});
    const r=await pool.query(
      "UPDATE notifications SET is_read=TRUE WHERE id=$1 AND recipient_user_id=$2 RETURNING id",
      [id,req.user.id]
    );
    if (!r.rowCount) return res.status(404).json({success:false,message:"Notification not found."});
    res.json({success:true});
  } catch(err) {
    console.error("Notification read:",err.message);
    res.status(500).json({success:false,message:"Could not update notification."});
  }
});
app.post("/api/notifications/read-all", authenticate, async (req,res) => {
  try {
    await pool.query("UPDATE notifications SET is_read=TRUE WHERE recipient_user_id=$1 AND is_read=FALSE",[req.user.id]);
    res.json({success:true});
  } catch(err) {
    console.error("Notification read-all:",err.message);
    res.status(500).json({success:false,message:"Could not mark notifications as read."});
  }
});

3) ADD THESE TABLE/INDEX STATEMENTS inside startServer(), alongside the other CREATE TABLE statements, before the indexes/log line:

  await pool.query(`
    CREATE TABLE IF NOT EXISTS notifications (
      id BIGSERIAL PRIMARY KEY,
      recipient_user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      actor_user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      type VARCHAR(30) NOT NULL,
      message VARCHAR(250) NOT NULL,
      post_id BIGINT REFERENCES posts(id) ON DELETE CASCADE,
      conversation_id BIGINT REFERENCES conversations(id) ON DELETE CASCADE,
      live_id BIGINT REFERENCES live_sessions(id) ON DELETE CASCADE,
      is_read BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
  await pool.query("CREATE INDEX IF NOT EXISTS idx_notifications_recipient ON notifications(recipient_user_id,id DESC)");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_notifications_unread ON notifications(recipient_user_id,is_read) WHERE is_read=FALSE");

4) ADD THESE NOTIFICATION TRIGGERS IN THE EXISTING ROUTES:

A. In POST /api/posts/:id/react, AFTER `await client.query("COMMIT");` and BEFORE `res.json(...)`, add:

    if (reacted) {
      const owner = await pool.query("SELECT user_id FROM posts WHERE id=$1", [id]);
      if (owner.rows[0]) await createNotification({
        recipientId: owner.rows[0].user_id, actorId: req.user.id,
        type:"reaction", message:"liked your post", postId:id
      });
    }

B. In POST /api/posts/:id/comments, AFTER `const u=await userById(req.user.id),c=r.rows[0];` and BEFORE `res.status(201)...`, add:

    const owner = await pool.query("SELECT user_id FROM posts WHERE id=$1", [id]);
    if (owner.rows[0]) await createNotification({
      recipientId: owner.rows[0].user_id, actorId: req.user.id,
      type:"comment", message:"commented on your post", postId:id
    });

C. In POST /api/conversations/:id/messages, AFTER the existing `io.to(`conversation:${id}`).emit(...)` and BEFORE `res.status(201)...`, add:

    const recipients = await pool.query(
      "SELECT user_id FROM conversation_members WHERE conversation_id=$1 AND user_id<>$2",
      [id, req.user.id]
    );
    for (const member of recipients.rows) {
      await createNotification({
        recipientId:member.user_id, actorId:req.user.id,
        type:"message", message:"sent you a message", conversationId:id
      });
    }

5) IMPORTANT SAFETY/BEHAVIOR NOTES
- Notifications are generated for post likes, post comments, and private messages only. No mass notification is sent to every member when someone posts or goes live, so the community will not be spammed.
- Socket.IO sends `notification:new` to the recipient's already-authenticated private `user:<id>` room. The included frontend polls the unread count every 30 seconds and refreshes the notification list when opened; it does not depend on Socket.IO being connected.
- Do not paste this whole patch over server.js. Insert each section at the locations above, then deploy the existing server.js with these additions.
