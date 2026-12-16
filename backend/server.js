{
  "name": "ggaibot-live",
  "version": "1.0.0",
  "description": "GG AI Bot - real deposits & automatic withdrawals",
  "main": "server.js",
  "scripts": {
    "start": "node server.js",
    "dev": "node server.js"
  },
  "dependencies": {
    "bcryptjs": "^2.4.3",
    "better-sqlite3": "^11.5.0",
    "cors": "^2.8.5",
    "dotenv": "^16.4.5",
    "ethers": "^6.13.4",
    "express": "^4.21.0",
    "jsonwebtoken": "^9.0.2",
    "node-fetch": "^2.7.0"
  },
  "engines": {
    "node": ">=18"
  }
}

/**
 * GG AI Bot Backend
 * - User accounts + balances
 * - Deposit monitoring on ETH address
 * - Automatic withdrawals (private key from env only)
 *
 * SECURITY:
 * - PRIVATE_KEY must be set as environment variable on Render
 * - NEVER commit the private key to Git
 * - Use a hot wallet with limited funds only
 */

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const { ethers } = require('ethers');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-production';
const ETH_ADDRESS = (process.env.ETH_ADDRESS || '0xA3aFa4E818160bcC9EE05fEa71BDC27Cb2e1C1dA').toLowerCase();
const PRIVATE_KEY = process.env.PRIVATE_KEY || null; // ONLY from environment
const RPC_URL = process.env.RPC_URL || 'https://ethereum.publicnode.com';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const MIN_WITHDRAW_ETH = parseFloat(process.env.MIN_WITHDRAW_ETH || '0.001');

// ---------- Database ----------
const dbPath = process.env.DB_PATH || path.join(__dirname, 'data.db');
const db = new Database(dbPath);

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    balance_eth REAL DEFAULT 0,
    is_admin INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS deposits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tx_hash TEXT UNIQUE NOT NULL,
    from_address TEXT,
    amount_eth REAL NOT NULL,
    user_id INTEGER,
    status TEXT DEFAULT 'detected',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS withdrawals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    to_address TEXT NOT NULL,
    amount_eth REAL NOT NULL,
    tx_hash TEXT,
    status TEXT DEFAULT 'pending',
    error TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    processed_at TEXT
  );

  CREATE TABLE IF NOT EXISTS processed_txs (
    tx_hash TEXT PRIMARY KEY,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
`);

// Default admin (change password immediately)
const admin = db.prepare('SELECT id FROM users WHERE username = ?').get(ADMIN_USERNAME);
if (!admin) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD || 'admin123', 10);
  db.prepare('INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, 1)').run(ADMIN_USERNAME, hash);
  console.log('Admin created:', ADMIN_USERNAME);
}

// ---------- Middleware ----------
app.use(cors());
app.use(express.json());

function auth(req, res, next) {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(h.slice(7), JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function adminOnly(req, res, next) {
  if (!req.user?.is_admin) return res.status(403).json({ error: 'Admin only' });
  next();
}

// ---------- Auth ----------
app.post('/api/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
  if (username.length < 3) return res.status(400).json({ error: 'Username too short' });
  if (password.length < 6) return res.status(400).json({ error: 'Password min 6 characters' });

  if (db.prepare('SELECT id FROM users WHERE username = ?').get(username)) {
    return res.status(400).json({ error: 'Username taken' });
  }

  const hash = bcrypt.hashSync(password, 10);
  const r = db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)').run(username, hash);
  const token = jwt.sign({ id: r.lastInsertRowid, username, is_admin: false }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: r.lastInsertRowid, username, balance_eth: 0, is_admin: false } });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || !bcrypt.compareSync(password || '', user.password_hash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  const token = jwt.sign(
    { id: user.id, username: user.username, is_admin: !!user.is_admin },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
  res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      balance_eth: user.balance_eth,
      is_admin: !!user.is_admin
    }
  });
});

app.get('/api/me', auth, (req, res) => {
  const user = db.prepare('SELECT id, username, balance_eth, is_admin FROM users WHERE id = ?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ ...user, is_admin: !!user.is_admin });
});

// ---------- Deposit info ----------
app.get('/api/deposit-info', auth, (req, res) => {
  res.json({
    eth_address: ETH_ADDRESS,
    network: 'Ethereum Mainnet',
    note: 'Send only ETH on Ethereum mainnet. Balance updates after confirmation.',
    min_deposit: 0.001
  });
});

// ---------- Manual credit (for testing / when auto-match is hard) ----------
// Users can still request credit; admin can approve. Auto watcher also runs.
app.post('/api/deposits/request', auth, async (req, res) => {
  const { tx_hash } = req.body || {};
  if (!tx_hash || typeof tx_hash !== 'string') {
    return res.status(400).json({ error: 'tx_hash required' });
  }
  const hash = tx_hash.trim().toLowerCase();
  if (!hash.startsWith('0x') || hash.length < 66) {
    return res.status(400).json({ error: 'Invalid transaction hash' });
  }

  try {
    const exists = db.prepare('SELECT id, user_id, status FROM deposits WHERE tx_hash = ?').get(hash);
    if (exists) {
      if (exists.status === 'credited') {
        return res.status(400).json({ error: 'This TX was already credited' });
      }
      return res.status(400).json({ error: 'TX already submitted' });
    }

    const provider = new ethers.JsonRpcProvider(RPC_URL);
    const tx = await provider.getTransaction(hash);
    if (!tx) {
      return res.status(400).json({ error: 'Transaction not found. Wait for confirmation and try again.' });
    }

    const to = (tx.to || '').toLowerCase();
    if (to !== ETH_ADDRESS) {
      return res.status(400).json({
        error: 'This TX did not send ETH to the deposit address',
        expected: ETH_ADDRESS,
        got: to
      });
    }

    const receipt = await provider.getTransactionReceipt(hash);
    if (!receipt || receipt.status !== 1) {
      return res.status(400).json({ error: 'Transaction not confirmed yet or failed' });
    }

    const amountEth = Number(ethers.formatEther(tx.value || 0));
    if (amountEth <= 0) {
      return res.status(400).json({ error: 'No ETH value in this transaction' });
    }

    // Credit user balance
    const credit = db.transaction(() => {
      db.prepare(`
        INSERT INTO deposits (tx_hash, from_address, amount_eth, user_id, status)
        VALUES (?, ?, ?, ?, 'credited')
      `).run(hash, (tx.from || '').toLowerCase(), amountEth, req.user.id);
      db.prepare('INSERT OR IGNORE INTO processed_txs (tx_hash) VALUES (?)').run(hash);
      db.prepare('UPDATE users SET balance_eth = balance_eth + ? WHERE id = ?').run(amountEth, req.user.id);
    });
    credit();

    const user = db.prepare('SELECT balance_eth FROM users WHERE id = ?').get(req.user.id);
    res.json({
      message: 'Deposit verified and credited',
      amount_eth: amountEth,
      balance_eth: user.balance_eth,
      tx_hash: hash
    });
  } catch (e) {
    console.error('Deposit verify error:', e);
    res.status(500).json({ error: e.message || 'Failed to verify deposit' });
  }
});

// ---------- Withdrawals (automatic) ----------
app.post('/api/withdraw', auth, async (req, res) => {
  const { to_address, amount_eth } = req.body || {};
  const amount = parseFloat(amount_eth);

  if (!to_address || !ethers.isAddress(to_address)) {
    return res.status(400).json({ error: 'Valid ETH address required' });
  }
  if (!amount || amount < MIN_WITHDRAW_ETH) {
    return res.status(400).json({ error: `Minimum withdrawal is ${MIN_WITHDRAW_ETH} ETH` });
  }

  const user = db.prepare('SELECT balance_eth FROM users WHERE id = ?').get(req.user.id);
  if (!user || user.balance_eth < amount) {
    return res.status(400).json({ error: 'Insufficient balance' });
  }

  if (!PRIVATE_KEY) {
    return res.status(503).json({
      error: 'Withdrawals not configured. Server PRIVATE_KEY missing.'
    });
  }

  // Lock balance first
  const lock = db.transaction(() => {
    const u = db.prepare('SELECT balance_eth FROM users WHERE id = ?').get(req.user.id);
    if (u.balance_eth < amount) throw new Error('Insufficient balance');
    db.prepare('UPDATE users SET balance_eth = balance_eth - ? WHERE id = ?').run(amount, req.user.id);
    const r = db.prepare(`
      INSERT INTO withdrawals (user_id, to_address, amount_eth, status)
      VALUES (?, ?, ?, 'processing')
    `).run(req.user.id, to_address, amount);
    return r.lastInsertRowid;
  });

  let withdrawalId;
  try {
    withdrawalId = lock();
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  // Send on-chain
  try {
    const provider = new ethers.JsonRpcProvider(RPC_URL);
    const wallet = new ethers.Wallet(PRIVATE_KEY, provider);
    const tx = await wallet.sendTransaction({
      to: to_address,
      value: ethers.parseEther(amount.toFixed(8))
    });
    await tx.wait(1);

    db.prepare(`
      UPDATE withdrawals SET status = 'completed', tx_hash = ?, processed_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(tx.hash, withdrawalId);

    res.json({
      message: 'Withdrawal sent',
      tx_hash: tx.hash,
      amount_eth: amount,
      to: to_address
    });
  } catch (e) {
    // Refund balance on failure
    db.prepare('UPDATE users SET balance_eth = balance_eth + ? WHERE id = ?').run(amount, req.user.id);
    db.prepare(`
      UPDATE withdrawals SET status = 'failed', error = ?, processed_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(e.message.slice(0, 300), withdrawalId);

    res.status(500).json({ error: 'Withdrawal failed: ' + e.message });
  }
});

app.get('/api/withdrawals/my', auth, (req, res) => {
  const rows = db.prepare(`
    SELECT id, to_address, amount_eth, tx_hash, status, error, created_at, processed_at
    FROM withdrawals WHERE user_id = ? ORDER BY created_at DESC LIMIT 50
  `).all(req.user.id);
  res.json(rows);
});


// ---------- Bot simulated profit tick ----------
app.post('/api/bot/tick', auth, (req, res) => {
  const user = db.prepare('SELECT balance_eth FROM users WHERE id = ?').get(req.user.id);
  if (!user || user.balance_eth < 0.001) {
    return res.status(400).json({ error: 'Need at least 0.001 ETH balance to run bot' });
  }
  // Small random profit or rare small loss (mostly profit)
  const r = Math.random();
  let change;
  if (r < 0.15) {
    change = -(Math.random() * 0.0003 + 0.00005); // small loss
  } else {
    change = Math.random() * 0.0008 + 0.0001; // small profit
  }
  // Cap so balance can't go negative from a tick
  if (user.balance_eth + change < 0) change = -user.balance_eth * 0.1;

  db.prepare('UPDATE users SET balance_eth = balance_eth + ? WHERE id = ?').run(change, req.user.id);
  const updated = db.prepare('SELECT balance_eth FROM users WHERE id = ?').get(req.user.id);
  res.json({
    change_eth: change,
    balance_eth: updated.balance_eth,
    type: change >= 0 ? 'profit' : 'loss'
  });
});

app.get('/api/balance', auth, (req, res) => {
  const u = db.prepare('SELECT balance_eth FROM users WHERE id = ?').get(req.user.id);
  res.json({ balance_eth: u?.balance_eth || 0 });
});

// ---------- Admin: credit deposit manually + list ----------
app.get('/api/admin/deposits', auth, adminOnly, (req, res) => {
  const rows = db.prepare(`
    SELECT d.*, u.username FROM deposits d
    LEFT JOIN users u ON u.id = d.user_id
    ORDER BY d.created_at DESC LIMIT 100
  `).all();
  res.json(rows);
});

app.post('/api/admin/credit', auth, adminOnly, (req, res) => {
  const { username, amount_eth, tx_hash } = req.body || {};
  const amount = parseFloat(amount_eth);
  if (!username || !amount || amount <= 0) {
    return res.status(400).json({ error: 'username and amount_eth required' });
  }
  const user = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const run = db.transaction(() => {
    db.prepare('UPDATE users SET balance_eth = balance_eth + ? WHERE id = ?').run(amount, user.id);
    if (tx_hash) {
      db.prepare(`
        INSERT OR IGNORE INTO deposits (tx_hash, amount_eth, user_id, status)
        VALUES (?, ?, ?, 'credited')
      `).run(tx_hash.toLowerCase(), amount, user.id);
    }
  });
  run();
  res.json({ message: `Credited ${amount} ETH to ${username}` });
});

// ---------- Simple deposit watcher (polls recent txs via public RPC) ----------
// Note: For production use Alchemy/Etherscan API. This is a basic poller.
let lastCheckedBlock = 0;

async function checkDeposits() {
  if (!ETH_ADDRESS) return;
  try {
    const provider = new ethers.JsonRpcProvider(RPC_URL);
    const current = await provider.getBlockNumber();
    const fromBlock = lastCheckedBlock || Math.max(current - 20, 0);
    lastCheckedBlock = current;

    // Check balance change is simpler for a first version; full tx parsing needs logs/API
    // For demo we rely on admin credit + user submitting tx_hash
    // Optional: integrate Etherscan API key later via ETHERSCAN_API_KEY
    if (process.env.ETHERSCAN_API_KEY) {
      const url = `https://api.etherscan.io/api?module=account&action=txlist&address=${ETH_ADDRESS}&startblock=${fromBlock}&endblock=${current}&sort=asc&apikey=${process.env.ETHERSCAN_API_KEY}`;
      const fetch = require('node-fetch');
      const resp = await fetch(url);
      const data = await resp.json();
      if (data.status === '1' && Array.isArray(data.result)) {
        for (const tx of data.result) {
          if (tx.to?.toLowerCase() !== ETH_ADDRESS) continue;
          if (tx.isError === '1') continue;
          const hash = tx.hash.toLowerCase();
          const already = db.prepare('SELECT tx_hash FROM processed_txs WHERE tx_hash = ?').get(hash);
          if (already) continue;

          const amountEth = Number(ethers.formatEther(tx.value));
          if (amountEth <= 0) continue;

          db.prepare('INSERT INTO processed_txs (tx_hash) VALUES (?)').run(hash);
          db.prepare(`
            INSERT OR IGNORE INTO deposits (tx_hash, from_address, amount_eth, status)
            VALUES (?, ?, ?, 'unassigned')
          `).run(hash, tx.from, amountEth);

          console.log('Deposit detected:', amountEth, 'ETH', hash);
        }
      }
    }
  } catch (e) {
    console.error('Deposit check error:', e.message);
  }
}

// Run watcher every 45s
setInterval(checkDeposits, 45000);
setTimeout(checkDeposits, 5000);

// Health
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    eth_address: ETH_ADDRESS,
    withdrawals_enabled: !!PRIVATE_KEY,
    deposit_watcher: !!process.env.ETHERSCAN_API_KEY
  });
});

// Serve frontend if present
const frontendDir = path.join(__dirname, '../frontend');
if (fs.existsSync(frontendDir)) {
  app.use(express.static(frontendDir));
  app.get('*', (req, res) => {
    res.sendFile(path.join(frontendDir, 'index.html'));
  });
}

app.listen(PORT, () => {
  console.log(`GG AI Bot live on port ${PORT}`);
  console.log(`Deposit address: ${ETH_ADDRESS}`);
  console.log(`Withdrawals: ${PRIVATE_KEY ? 'ENABLED' : 'DISABLED (set PRIVATE_KEY)'}`);
});
