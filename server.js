require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const session = require('express-session');
const MongoStore = require('connect-mongo').default;
const path = require('path');

const dns = require('dns')
let resolver = new dns.Resolver;
dns.setServers(["8.8.8.8", '8.8.4.4'])

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ─── Username hashing (SHA-256) ───────────────────────────────────────────────
const SALT = process.env.HASH_SALT || 'bucketlist-salt-2024';
function hashUsername(value) {
  return crypto.createHmac('sha256', SALT).update(value.toLowerCase()).digest('hex');
}

// ─── MongoDB ──────────────────────────────────────────────────────────────────
mongoose.connect(process.env.MONGODB_URI)
  .then(async () => {
    console.log('✅ Connected to MongoDB');
    // Clean up displayName from existing user documents
    try {
      const result = await mongoose.connection.collection('users').updateMany(
        {},
        { $unset: { displayName: "" } }
      );
      if (result.modifiedCount > 0) {
        console.log(`✅ Cleaned up ${result.modifiedCount} user documents (removed displayName)`);
      }
    } catch (err) {
      console.warn('⚠️ Cleanup warning:', err.message);
    }
  })
  .catch(err => console.error('❌ MongoDB error:', err));

// ─── Sessions ─────────────────────────────────────────────────────────────────
app.use(session({
  secret: process.env.SESSION_SECRET || 'bucketlist-default-secret',
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({ mongoUrl: process.env.MONGODB_URI }),
  cookie: { maxAge: 1000 * 60 * 60 * 24 * 7 }
}));

// ─── Schemas ──────────────────────────────────────────────────────────────────
const userSchema = new mongoose.Schema({
  username:    { type: String, required: true, unique: true }, // SHA-256 hashed
  password:    { type: String, required: true },               // bcrypt hashed
  createdAt:   { type: Date, default: Date.now }
});

const itemSchema = new mongoose.Schema({
  userId:    { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  text:      { type: String, required: true },
  done:      { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
const Item = mongoose.model('Item', itemSchema);

// ─── Auth Middleware ──────────────────────────────────────────────────────────
function auth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  next();
}

// ─── Auth Routes ──────────────────────────────────────────────────────────────

// Check username availability
app.get('/api/auth/check-username/:username', async (req, res) => {
  try {
    const hashed = hashUsername(req.params.username);
    const exists = await User.findOne({ username: hashed });
    res.json({ available: !exists });
  } catch {
    res.status(500).json({ error: 'Server error' });
  }
});

// Sign Up
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
    if (username.length < 3) return res.status(400).json({ error: 'Username must be at least 3 characters' });
    if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });

    const hashedUsername = hashUsername(username);
    const exists = await User.findOne({ username: hashedUsername });
    if (exists) return res.status(409).json({ error: 'Username already taken' });

    const hashedPassword = await bcrypt.hash(password, 12); // bcrypt for password
    const user = await User.create({
      username: hashedUsername,
      password: hashedPassword
    });

    req.session.userId = user._id;
    res.status(201).json({ success: true });
  } catch (err) {
    if (err.code === 11000) return res.status(409).json({ error: 'Username already taken' });
    res.status(500).json({ error: 'Server error' });
  }
});

// Sign In
app.post('/api/auth/signin', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });

    const hashedUsername = hashUsername(username);
    const user = await User.findOne({ username: hashedUsername });
    if (!user) return res.status(401).json({ error: 'Invalid username or password' });

    const match = await bcrypt.compare(password, user.password); // bcrypt compare
    if (!match) return res.status(401).json({ error: 'Invalid username or password' });

    req.session.userId = user._id;
    res.json({ success: true });
  } catch {
    res.status(500).json({ error: 'Server error' });
  }
});

// Sign Out
app.post('/api/auth/signout', (req, res) => {
  req.session.destroy(() => res.json({ success: true }));
});

// Get current session
app.get('/api/auth/me', (req, res) => {
  res.json({ loggedIn: !!req.session.userId });
});

// ─── Bucket List Routes ───────────────────────────────────────────────────────

app.get('/api/items', auth, async (req, res) => {
  try {
    const items = await Item.find({ userId: req.session.userId }).sort({ createdAt: -1 });
    res.json(items);
  } catch {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/items', auth, async (req, res) => {
  try {
    const { texts } = req.body;
    if (!texts || !texts.length) return res.status(400).json({ error: 'No items provided' });
    const docs = texts.map(text => ({ userId: req.session.userId, text }));
    const created = await Item.insertMany(docs);
    res.status(201).json(created);
  } catch {
    res.status(500).json({ error: 'Server error' });
  }
});

app.patch('/api/items/:id', auth, async (req, res) => {
  try {
    const item = await Item.findOne({ _id: req.params.id, userId: req.session.userId });
    if (!item) return res.status(404).json({ error: 'Item not found' });
    item.done = !item.done;
    await item.save();
    res.json(item);
  } catch {
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/items/:id', auth, async (req, res) => {
  try {
    await Item.findOneAndDelete({ _id: req.params.id, userId: req.session.userId });
    res.json({ success: true });
  } catch {
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── Start ────────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));