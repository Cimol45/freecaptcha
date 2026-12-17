require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'freecaptcha-secret-change-me';
const FAUCETPAY_MERCHANT = process.env.FAUCETPAY_MERCHANT_USERNAME || '';
const API_KEY_PRICE = parseFloat(process.env.API_KEY_PRICE || '0.50');
const MIN_TOPUP = parseFloat(process.env.MIN_TOPUP || '0.10');
const PAYMENT_ENABLED = !!FAUCETPAY_MERCHANT;

const db = new Database(path.join(__dirname, 'captcha.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, api_key TEXT UNIQUE NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS balances (user_id INTEGER PRIMARY KEY, amount REAL DEFAULT 0, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (user_id) REFERENCES users(id));
CREATE TABLE IF NOT EXISTS topup_transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, order_id TEXT UNIQUE NOT NULL, amount REAL NOT NULL, status TEXT DEFAULT 'pending', currency TEXT, faucetpay_token TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, paid_at DATETIME, FOREIGN KEY (user_id) REFERENCES users(id));
CREATE TABLE IF NOT EXISTS api_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, key_value TEXT UNIQUE NOT NULL, name TEXT, price_paid REAL NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (user_id) REFERENCES users(id));
CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, type TEXT NOT NULL, sitekey TEXT NOT NULL, url TEXT NOT NULL, status TEXT DEFAULT 'processing', token TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, completed_at DATETIME, FOREIGN KEY (user_id) REFERENCES users(id));
`);

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

const generateApiKey = () => 'fc_' + crypto.randomBytes(24).toString('hex');
const generateTaskId = () => 'task_' + crypto.randomBytes(8).toString('hex');

const authMiddleware = (req, res, next) => {
  const apiKey = req.headers['x-api-key'];
  if (!apiKey) return res.status(401).json({ error: 'API key diperlukan' });
  const user = db.prepare('SELECT * FROM users WHERE api_key = ?').get(apiKey);
  if (!user) return res.status(401).json({ error: 'API key tidak valid' });
  req.user = user; next();
};

const jwtMiddleware = (req, res, next) => {
  const auth = req.headers['authorization'];
  if (!auth) return res.status(401).json({ error: 'Token diperlukan' });
  try {
    const payload = jwt.verify(auth.replace('Bearer ', ''), JWT_SECRET);
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.id);
    if (!user) return res.status(401).json({ error: 'User tidak ditemukan' });
    req.user = user; next();
  } catch (e) { return res.status(401).json({ error: 'Token tidak valid' }); }
};

const ensureBalance = (userId) => {
  if (!db.prepare('SELECT * FROM balances WHERE user_id = ?').get(userId)) {
    db.prepare('INSERT INTO balances (user_id, amount) VALUES (?, 0)').run(userId);
  }
};

async function verifyFaucetPayPayment(token) {
  try {
    const res = await fetch('https://faucetpay.io/merchant/get-payment/' + encodeURIComponent(token));
    if (res.status !== 200) return null;
    const data = await res.json();
    return data && data.valid === true ? data : null;
  } catch { return null; }
}

app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, username } = req.body;
    if (!email || !password || !username) return res.status(400).json({ error: 'Semua field harus diisi' });
    if (password.length < 6) return res.status(400).json({ error: 'Password minimal 6 karakter' });
    if (db.prepare('SELECT id FROM users WHERE email = ? OR username = ?').get(email, username))
      return res.status(400).json({ error: 'Email atau username sudah terdaftar' });
    const hashed = await bcrypt.hash(password, 10);
    const apiKey = generateApiKey();
    const info = db.prepare('INSERT INTO users (username, email, password, api_key) VALUES (?, ?, ?, ?)').run(username, email, hashed, apiKey);
    ensureBalance(info.lastInsertRowid);
    const user = db.prepare('SELECT id, username, email, api_key FROM users WHERE id = ?').get(info.lastInsertRowid);
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, username: user.username, email: user.email, apiKey: user.api_key } });
  } catch (e) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user || !(await bcrypt.compare(password, user.password))) return res.status(401).json({ error: 'Email atau password salah' });
    ensureBalance(user.id);
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, username: user.username, email: user.email, apiKey: user.api_key } });
  } catch (e) { res.status(500).json({ error: 'Server error' }); }
});

app.get('/api/balance', jwtMiddleware, (req, res) => {
  ensureBalance(req.user.id);
  const bal = db.prepare('SELECT amount FROM balances WHERE user_id = ?').get(req.user.id);
  res.json({ balance: bal ? bal.amount : 0, paymentEnabled: PAYMENT_ENABLED, apiKeyPrice: API_KEY_PRICE, minTopup: MIN_TOPUP });
});

app.post('/api/topup/create', jwtMiddleware, async (req, res) => {
  if (!PAYMENT_ENABLED) return res.status(503).json({ error: 'Pembayaran belum tersedia. Isi FAUCETPAY_MERCHANT_USERNAME di environment.' });
  try {
    const amt = parseFloat(req.body.amount);
    if (!amt || amt < MIN_TOPUP) return res.status(400).json({ error: `Minimal top up ${MIN_TOPUP} USD` });
    const orderId = `TOPUP-${req.user.id}-${Date.now()}`;
    db.prepare('INSERT INTO topup_transactions (user_id, order_id, amount) VALUES (?, ?, ?)').run(req.user.id, orderId, amt);
    const host = process.env.PUBLIC_URL || (req.protocol + '://' + req.get('host'));
    res.json({
      orderId, amount: amt,
      faucetpayParams: {
        merchant_username: FAUCETPAY_MERCHANT,
        item_description: `Top up FreeCaptcha (${amt} USD)`,
        amount1: amt.toFixed(2),
        currency1: 'USD',
        custom: orderId,
        callback_url: `${host}/api/faucetpay/callback`,
        success_url: `${host}/#dashboard`,
        cancel_url: `${host}/#dashboard`
      }
    });
  } catch (e) { res.status(500).json({ error: 'Gagal membuat transaksi' }); }
});

app.get('/api/faucetpay/callback', async (req, res) => {
  try {
    const token = req.query.token;
    if (!token) return res.redirect('/#dashboard');
    const verified = await verifyFaucetPayPayment(token);
    if (!verified) return res.redirect('/#dashboard?payment=failed');
    const trx = db.prepare('SELECT * FROM topup_transactions WHERE order_id = ?').get(verified.custom);
    if (!trx) return res.redirect('/#dashboard?payment=failed');
    if (trx.status === 'success') return res.redirect('/#dashboard?payment=already');
    const amount = parseFloat(verified.amount);
    if (!amount || amount <= 0) return res.redirect('/#dashboard?payment=failed');
    db.transaction(() => {
      ensureBalance(trx.user_id);
      db.prepare('UPDATE balances SET amount = amount + ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(amount, trx.user_id);
      db.prepare('UPDATE topup_transactions SET status = ?, currency = ?, faucetpay_token = ?, paid_at = CURRENT_TIMESTAMP WHERE id = ?').run('success', verified.currency || 'USD', token, trx.id);
    })();
    return res.redirect('/#dashboard?payment=success');
  } catch { return res.redirect('/#dashboard?payment=failed'); }
});

app.get('/api/topup/history', jwtMiddleware, (req, res) => {
  res.json({ history: db.prepare('SELECT id, order_id, amount, status, currency, created_at, paid_at FROM topup_transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 30').all(req.user.id) });
});

app.post('/api/apikey/buy', jwtMiddleware, (req, res) => {
  ensureBalance(req.user.id);
  const bal = db.prepare('SELECT amount FROM balances WHERE user_id = ?').get(req.user.id).amount;
  if (bal < API_KEY_PRICE) return res.status(400).json({ error: `Saldo tidak cukup. Butuh ${API_KEY_PRICE} USD, saldo Anda ${bal.toFixed(2)} USD` });
  const newKey = db.transaction(() => {
    db.prepare('UPDATE balances SET amount = amount - ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?').run(API_KEY_PRICE, req.user.id);
    const k = generateApiKey();
    db.prepare('INSERT INTO api_keys (user_id, key_value, name, price_paid) VALUES (?, ?, ?, ?)').run(req.user.id, k, 'Key #' + Date.now(), API_KEY_PRICE);
    return k;
  })();
  res.json({ apiKey: newKey, price: API_KEY_PRICE });
});

app.get('/api/apikey/list', jwtMiddleware, (req, res) => {
  res.json({ keys: db.prepare('SELECT id, key_value, name, price_paid, created_at FROM api_keys WHERE user_id = ? ORDER BY created_at DESC').all(req.user.id) });
});

app.post('/api/solve', authMiddleware, (req, res) => {
  const { sitekey, url, type } = req.body;
  if (!sitekey || !url || !type) return res.status(400).json({ error: 'sitekey, url, type wajib diisi' });
  const id = generateTaskId();
  db.prepare('INSERT INTO tasks (id, user_id, type, sitekey, url) VALUES (?, ?, ?, ?, ?)').run(id, req.user.id, type, sitekey, url);
  setTimeout(() => {
    const ok = Math.random() < 0.85;
    const tok = '03AGdBq26' + crypto.randomBytes(40).toString('base64').replace(/[^a-zA-Z0-9]/g, '');
    db.prepare('UPDATE tasks SET status = ?, token = ?, completed_at = CURRENT_TIMESTAMP WHERE id = ?').run(ok ? 'success' : 'failed', ok ? tok : null, id);
  }, 3000 + Math.random() * 4000);
  res.json({ id, status: 'processing' });
});

app.get('/api/result/:id', authMiddleware, (req, res) => {
  const t = db.prepare('SELECT * FROM tasks WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!t) return res.status(404).json({ error: 'Task tidak ditemukan' });
  res.json({ id: t.id, status: t.status, ...(t.status === 'success' ? { token: t.token } : {}) });
});

app.get('/api/history', authMiddleware, (req, res) => {
  res.json({ history: db.prepare('SELECT id, type, sitekey, status, created_at as createdAt FROM tasks WHERE user_id = ? ORDER BY created_at DESC LIMIT 50').all(req.user.id) });
});

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Not found' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => console.log('FreeCaptcha on ' + PORT));
