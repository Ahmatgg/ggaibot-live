# GG AI Bot – Live (Real ETH)

## Features
- User register / login
- ETH deposit address monitoring (with Etherscan API key)
- Automatic ETH withdrawals (private key from environment only)
- Admin can manually credit deposits
- SQLite database

## Deposit address
`0xA3aFa4E818160bcC9EE05fEa71BDC27Cb2e1C1dA`

## Security (read carefully)

1. **PRIVATE_KEY** must only be set in Render Environment Variables  
   Never put it in code or GitHub.

2. Use a **hot wallet with limited funds** only.

3. Default admin:
   - Username: `admin`
   - Password: `admin123`  
   Change immediately.

4. For deposit auto-detection, add a free **Etherscan API key**:
   https://etherscan.io/apis

---

## Deploy on Render.com

### 1. Push this project to a public GitHub repo

### 2. On Render
1. New → Web Service
2. Connect the GitHub repo
3. Root directory: `backend`
4. Build command: `npm install`
5. Start command: `node server.js`
6. Instance: Free

### 3. Environment Variables on Render

| Key | Value |
|-----|--------|
| `JWT_SECRET` | long random string |
| `ETH_ADDRESS` | `0xA3aFa4E818160bcC9EE05fEa71BDC27Cb2e1C1dA` |
| `PRIVATE_KEY` | your wallet private key (no 0x prefix or with 0x – ethers accepts both) |
| `ADMIN_USERNAME` | `admin` |
| `ADMIN_PASSWORD` | strong password |
| `RPC_URL` | `https://eth.llamarpc.com` (or Alchemy/Infura URL) |
| `ETHERSCAN_API_KEY` | your free Etherscan key |
| `MIN_WITHDRAW_ETH` | `0.001` |

### 4. After deploy
Copy the Render URL (e.g. `https://ggaibot.onrender.com`)

---

## How money flows

**Deposit**
1. User sends ETH to the address
2. Watcher detects TX (needs Etherscan key) OR admin credits manually
3. User balance increases

**Withdraw**
1. User requests withdraw (address + amount)
2. Server checks balance
3. Server sends ETH using PRIVATE_KEY
4. Balance decreases, TX hash returned

---

## Important
- Free Render instances sleep after inactivity (first request can be slow)
- For always-on you need a paid instance
- Test with tiny amounts first
