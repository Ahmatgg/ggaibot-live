/**
 * GG AI Bot Backend (Render-friendly, no native SQLite)
 */
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { ethers } = require('ethers');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-production';
const ETH_ADDRESS = (process.env.ETH_ADDRESS || '0xA3aFa4E818160bcC9EE05fEa71BDC27Cb2e1C1dA').toLowerCase();
const PRIVATE_KEY = process.env.PRIVATE_KEY || null;
const RPC_URL = process.env.RPC_URL || 'https://ethereum.publicnode.com';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const MIN_WITHDRAW_ETH = parseFloat(process.env.MIN_WITHDRAW_ETH || '0.001');

// ----- Simple JSON database (works on Render free) -----
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

function loadDb() {
  try {
    if (fs.existsSync(DB_FILE)) {
      const d = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
      d.users = d.users || [];
      d.deposits = d.deposits || [];
      d.withdrawals = d.withdrawals || [];
      d.processed_txs = d.processed_txs || [];
      d.trades = d.trades || [];
      return d;
    }
  } catch (e) {
    console.error('DB load error', e.message);
  }
  return { users: [], deposits: [], withdrawals: [], processed_txs: [], trades: [] };
}

function saveDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

let db = loadDb();

// Ensure admin exists
if (!db.users.find(u => u.username === ADMIN_USERNAME)) {
  db.users.push({
    id: 1,
    username: ADMIN_USERNAME,
    password_hash: bcrypt.hashSync(process.env.ADMIN_PASSWORD || 'admin123', 10),
    balance_eth: 0,
    is_admin: true,
    created_at: new Date().toISOString()
  });
  saveDb(db);
  console.log('Admin created:', ADMIN_USERNAME);
}

function nextId(list) {
  return list.reduce((m, x) => Math.max(m, x.id || 0), 0) + 1;
}

app.use(cors());
app.use(express.json());

function auth(req, res, next) {
  const h = req.headers.authorization;
  if (!h || !h.startsWith('Bearer ')) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(h.slice(7), JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function adminOnly(req, res, next) {
  if (!req.user || !req.user.is_admin) return res.status(403).json({ error: 'Admin only' });
  next();
}

// ----- Auth -----
app.post('/api/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
  if (username.length < 3) return res.status(400).json({ error: 'Username too short' });
  if (password.length < 6) return res.status(400).json({ error: 'Password min 6 characters' });
  if (db.users.find(u => u.username === username)) return res.status(400).json({ error: 'Username taken' });

  const user = {
    id: nextId(db.users),
    username,
    password_hash: bcrypt.hashSync(password, 10),
    balance_eth: 0,
    is_admin: false,
    created_at: new Date().toISOString()
  };
  db.users.push(user);
  saveDb(db);

  const token = jwt.sign({ id: user.id, username, is_admin: false }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, username, balance_eth: 0, is_admin: false } });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = db.users.find(u => u.username === username);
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
    user: { id: user.id, username: user.username, balance_eth: user.balance_eth, is_admin: !!user.is_admin }
  });
});

app.get('/api/me', auth, (req, res) => {
  const user = db.users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ id: user.id, username: user.username, balance_eth: user.balance_eth, is_admin: !!user.is_admin });
});

app.get('/api/deposit-info', auth, (req, res) => {
  res.json({
    eth_address: ETH_ADDRESS,
    network: 'Ethereum Mainnet',
    note: 'Send only ETH on Ethereum mainnet. Then paste the TX hash to credit your balance.',
    min_deposit: 0.001
  });
});

// Verify TX on-chain and credit user
app.post('/api/deposits/request', auth, async (req, res) => {
  const { tx_hash } = req.body || {};
  if (!tx_hash || typeof tx_hash !== 'string') return res.status(400).json({ error: 'tx_hash required' });
  const hash = tx_hash.trim().toLowerCase();
  if (!hash.startsWith('0x') || hash.length < 66) return res.status(400).json({ error: 'Invalid transaction hash' });

  try {
    if (db.deposits.find(d => d.tx_hash === hash && d.status === 'credited')) {
      return res.status(400).json({ error: 'This TX was already credited' });
    }

    const provider = new ethers.JsonRpcProvider(RPC_URL);
    const tx = await provider.getTransaction(hash);
    if (!tx) return res.status(400).json({ error: 'Transaction not found. Wait and try again.' });

    const to = (tx.to || '').toLowerCase();
    if (to !== ETH_ADDRESS) {
      return res.status(400).json({ error: 'TX did not send to deposit address', expected: ETH_ADDRESS, got: to });
    }

    const receipt = await provider.getTransactionReceipt(hash);
    if (!receipt || receipt.status !== 1) {
      return res.status(400).json({ error: 'Transaction not confirmed yet or failed' });
    }

    const amountEth = Number(ethers.formatEther(tx.value || 0));
    if (amountEth <= 0) return res.status(400).json({ error: 'No ETH value in this transaction' });

    const user = db.users.find(u => u.id === req.user.id);
    if (!user) return res.status(404).json({ error: 'User not found' });

    user.balance_eth = Number(user.balance_eth) + amountEth;
    db.deposits.push({
      id: nextId(db.deposits),
      tx_hash: hash,
      from_address: (tx.from || '').toLowerCase(),
      amount_eth: amountEth,
      user_id: user.id,
      status: 'credited',
      created_at: new Date().toISOString()
    });
    if (!db.processed_txs.includes(hash)) db.processed_txs.push(hash);
    saveDb(db);

    res.json({ message: 'Deposit verified and credited', amount_eth: amountEth, balance_eth: user.balance_eth, tx_hash: hash });
  } catch (e) {
    console.error('Deposit verify error:', e);
    res.status(500).json({ error: e.message || 'Failed to verify deposit' });
  }
});

// Withdraw
app.post('/api/withdraw', auth, async (req, res) => {
  const { to_address, amount_eth } = req.body || {};
  const amount = parseFloat(amount_eth);

  if (!to_address || !ethers.isAddress(to_address)) {
    return res.status(400).json({ error: 'Valid ETH address required' });
  }
  if (!amount || amount < MIN_WITHDRAW_ETH) {
    return res.status(400).json({ error: `Minimum withdrawal is ${MIN_WITHDRAW_ETH} ETH` });
  }

  const user = db.users.find(u => u.id === req.user.id);
  if (!user || Number(user.balance_eth) < amount) {
    return res.status(400).json({ error: 'Insufficient balance' });
  }
  if (!PRIVATE_KEY) {
    return res.status(503).json({ error: 'Withdrawals not configured. PRIVATE_KEY missing.' });
  }

  user.balance_eth = Number(user.balance_eth) - amount;
  const wid = nextId(db.withdrawals);
  db.withdrawals.push({
    id: wid,
    user_id: user.id,
    to_address,
    amount_eth: amount,
    tx_hash: null,
    status: 'processing',
    error: null,
    created_at: new Date().toISOString(),
    processed_at: null
  });
  saveDb(db);

  try {
    const provider = new ethers.JsonRpcProvider(RPC_URL);
    const wallet = new ethers.Wallet(PRIVATE_KEY, provider);
    const tx = await wallet.sendTransaction({
      to: to_address,
      value: ethers.parseEther(amount.toFixed(8))
    });
    await tx.wait(1);

    const w = db.withdrawals.find(x => x.id === wid);
    w.status = 'completed';
    w.tx_hash = tx.hash;
    w.processed_at = new Date().toISOString();
    saveDb(db);

    res.json({ message: 'Withdrawal sent', tx_hash: tx.hash, amount_eth: amount, to: to_address });
  } catch (e) {
    user.balance_eth = Number(user.balance_eth) + amount;
    const w = db.withdrawals.find(x => x.id === wid);
    if (w) {
      w.status = 'failed';
      w.error = String(e.message).slice(0, 300);
      w.processed_at = new Date().toISOString();
    }
    saveDb(db);
    res.status(500).json({ error: 'Withdrawal failed: ' + e.message });
  }
});

app.get('/api/withdrawals/my', auth, (req, res) => {
  const rows = db.withdrawals
    .filter(w => w.user_id === req.user.id)
    .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''))
    .slice(0, 50);
  res.json(rows);
});

app.get('/api/balance', auth, (req, res) => {
  const user = db.users.find(u => u.id === req.user.id);
  res.json({ balance_eth: user ? user.balance_eth : 0 });
});

// Bot tick — simulates a trade decision and applies P/L to the user's balance.
// NOTE: This is a simulated trading engine (no real exchange orders). Real trading
// would require exchange API keys and order execution integration.
const BOT_CONFIG = {
  'eth-momentum': { winRate: 0.58, minPct: 0.002, maxPct: 0.018, feePct: 0.0004 },
  'btc-swing':    { winRate: 0.55, minPct: 0.003, maxPct: 0.028, feePct: 0.0005 },
  'grid-trader':  { winRate: 0.60, minPct: 0.001, maxPct: 0.012, feePct: 0.0003 },
  'ai-scout':     { winRate: 0.52, minPct: 0.004, maxPct: 0.040, feePct: 0.0006 }
};
const DEFAULT_BOT = { winRate: 0.55, minPct: 0.002, maxPct: 0.02, feePct: 0.0004 };

function rand(min, max) { return Math.random() * (max - min) + min; }
function pick(arr) { return arr[Math.floor(Math.random() * arr.length)]; }
function roundEth(n) { return Math.round((Number(n) + Number.EPSILON) * 1e8) / 1e8; }

app.post('/api/bot/tick', auth, (req, res) => {
  const botId = String((req.body && req.body.bot) || 'eth-momentum').trim();
  const pair = String((req.body && req.body.pair) || 'ETH / USDT').trim();
  const strategy = String((req.body && req.body.strategy) || 'AI Bot').trim();

  const user = db.users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const balance = Number(user.balance_eth || 0);
  if (balance < 0.001) {
    return res.status(400).json({ error: 'Need at least 0.001 ETH balance to run bot' });
  }

  const cfg = BOT_CONFIG[botId] || DEFAULT_BOT;
  const basePrice = pair.toUpperCase().includes('BTC') ? 65000 : (pair.toUpperCase().includes('ETH') ? 3200 : 1);
  const price = basePrice * (1 + rand(-0.01, 0.01));

  const won = Math.random() < cfg.winRate;
  const movePct = rand(cfg.minPct, cfg.maxPct);
  const grossPct = won ? movePct : -movePct;

  // Use a fraction of balance as position size so P/L is realistic.
  const positionFraction = rand(0.10, 0.35);
  const positionSize = balance * positionFraction;
  let pnlEth = positionSize * grossPct;
  pnlEth -= positionSize * cfg.feePct; // fee
  pnlEth = roundEth(pnlEth);

  let newBalance = roundEth(balance + pnlEth);
  if (newBalance < 0) { // safety clamp
    pnlEth = -roundEth(balance);
    newBalance = 0;
  }

  user.balance_eth = newBalance;
  user.bot = user.bot || { ticks: 0 };
  user.bot.running = true;
  user.bot.botId = botId;
  user.bot.pair = pair;
  user.bot.strategy = strategy;
  user.bot.ticks = Number(user.bot.ticks || 0) + 1;
  user.bot.last_tick_at = new Date().toISOString();

  const pct = (pnlEth / Math.max(balance, 0.00000001)) * 100;
  const sign = pnlEth >= 0 ? '+' : '';
  const action = won
    ? pick(['BUY -> SELL', 'LONG closed', 'Scalp win', 'Momentum exit'])
    : pick(['BUY -> SELL', 'LONG closed', 'Stop loss hit', 'Reversal exit']);
  const mood = won
    ? pick(['took profit', 'hit target', 'captured move', 'closed green'])
    : pick(['cut loss', 'protected capital', 'stopped out', 'closed red']);
  const message = `${strategy} scanned ${pair} at $${price.toFixed(2)}. ${action}: ${mood}. P/L ${sign}${pnlEth.toFixed(6)} ETH (${sign}${pct.toFixed(2)}%). Balance: ${newBalance.toFixed(6)} ETH. (tick #${user.bot.ticks})`;
  user.bot.last_message = message;

  if (!Array.isArray(db.trades)) db.trades = [];
  db.trades.push({
    id: nextId(db.trades),
    user_id: user.id,
    bot_id: botId,
    pair,
    strategy,
    side: won ? 'win' : 'loss',
    price: roundEth(price),
    position_eth: roundEth(positionSize),
    pnl_eth: pnlEth,
    balance_after_eth: newBalance,
    created_at: new Date().toISOString()
  });
  if (db.trades.length > 5000) db.trades = db.trades.slice(-5000);

  saveDb(db);

  res.json({
    ok: true,
    balance_eth: newBalance,
    change_eth: pnlEth,
    type: won ? 'win' : 'loss',
    message,
    trade: {
      side: won ? 'win' : 'loss',
      pnl_eth: pnlEth,
      price: roundEth(price),
      position_eth: roundEth(positionSize),
      balance_eth: newBalance
    }
  });
});

// Admin credit
app.post('/api/admin/credit', auth, adminOnly, (req, res) => {
  const { username, amount_eth, tx_hash } = req.body || {};
  const amount = parseFloat(amount_eth);
  if (!username || !amount || amount <= 0) return res.status(400).json({ error: 'username and amount_eth required' });
  const user = db.users.find(u => u.username === username);
  if (!user) return res.status(404).json({ error: 'User not found' });

  user.balance_eth = Number(user.balance_eth) + amount;
  if (tx_hash) {
    db.deposits.push({
      id: nextId(db.deposits),
      tx_hash: String(tx_hash).toLowerCase(),
      amount_eth: amount,
      user_id: user.id,
      status: 'credited',
      created_at: new Date().toISOString()
    });
  }
  saveDb(db);
  res.json({ message: `Credited ${amount} ETH to ${username}` });
});

app.get('/api/admin/deposits', auth, adminOnly, (req, res) => {
  const rows = db.deposits
    .slice()
    .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''))
    .slice(0, 100)
    .map(d => {
      const u = db.users.find(x => x.id === d.user_id);
      return { ...d, username: u ? u.username : null };
    });
  res.json(rows);
});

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
  console.log(`Withdrawals: ${PRIVATE_KEY ? 'ENABLED' : 'DISABLED'}`);
});
