require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const MongoStore = require('connect-mongo').default;
const path = require('path');
const dns = require('dns')

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

let resolver = new dns.Resolver;
dns.setServers(["8.8.8.8", '8.8.4.4'])


// ─── MongoDB Connection ───────────────────────────────────────────────────────
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('✅ Connected to MongoDB'))
  .catch(err => console.error('❌ MongoDB error:', err));

// ─── Sessions (stored in MongoDB, no JWT secret needed) ──────────────────────
app.use(session({
  secret: process.env.SESSION_SECRET || 'bucketlist-default-secret',
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({ mongoUrl: process.env.MONGODB_URI }),
  cookie: { maxAge: 1000 * 60 * 60 * 24 * 7 } // 7 days
}));

// ─── Schemas ──────────────────────────────────────────────────────────────────
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
});

const itemSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  text: { type: String, required: true },
  done: { type: Boolean, default: false },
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
    const exists = await User.findOne({ username: req.params.username.toLowerCase() });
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

    const exists = await User.findOne({ username: username.toLowerCase() });
    if (exists) return res.status(409).json({ error: 'Username already taken' });

    const hash = await bcrypt.hash(password, 12);
    const user = await User.create({ username: username.toLowerCase(), password: hash });

    req.session.userId = user._id;
    req.session.username = user.username;

    res.status(201).json({ username: user.username });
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

    const user = await User.findOne({ username: username.toLowerCase() });
    if (!user) return res.status(401).json({ error: 'Invalid username or password' });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: 'Invalid username or password' });

    req.session.userId = user._id;
    req.session.username = user.username;

    res.json({ username: user.username });
  } catch {
    res.status(500).json({ error: 'Server error' });
  }
});

// Sign Out
app.post('/api/auth/signout', (req, res) => {
  req.session.destroy(() => res.json({ success: true }));
});

// Get current session (used on page load)
app.get('/api/auth/me', (req, res) => {
  if (req.session.userId) {
    res.json({ loggedIn: true, username: req.session.username });
  } else {
    res.json({ loggedIn: false });
  }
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
