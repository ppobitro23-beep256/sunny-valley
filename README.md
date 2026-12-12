# Sunny Valley

Hay Day-er moto 3D farming game: account, cloud save, Valley Points (asol taka), crypto deposit, withdraw ar admin panel.

## File gulo

| File | Ki ache |
|---|---|
| `server.js` | Pura server: account, save, VP, wallet, withdraw, admin API, mela, team, market, storm, analytics, live feed |
| `deposit.py` | Crypto deposit engine (BSC, Solana, Polygon, Binance Pay). `server.js` nijei eta chalay |
| `public/index.html` | Game |
| `public/admin.html` | Admin panel (`/admin`) |
| `public/sw.js` | Push notification |
| `public/qrcode.js` | QR code |
| `public/i18n/` | 15 language-er translation (game) ar admin-er Italian |
| `public/assets/` | 3D model ar texture |
| `Dockerfile`, `package.json` | Render-e chalanor jonno |

Translation bodlate chaile `public/i18n/<lang>.json` file-e English lekhar pashe notun lekha bosao.

## Render-e chalano

1. GitHub-e ei file gulo private repo-te dao.
2. Render → New → Web Service → repo bachai koro. Runtime **Docker**, health check `/api/health`.
3. Postgres lagbe (Neon ba Render Postgres).
4. Niche-r key gulo Render-er **Environment**-e dao. **GitHub-e kokhono asol key dio na.**

### Lagbei

| Key | Ki |
|---|---|
| `DATABASE_URL` | Postgres link |
| `JWT_SECRET` | 24+ akkhorer random lekha |
| `ADMIN_USER`, `ADMIN_PASS` | Admin panel login (password 10+) |

### Deposit
| Key | Ki |
|---|---|
| `HD_MASTER_MNEMONIC` | **Notun** 12/24 word seed, Easy Shop-er ta na |
| `BSC_RPC_URL`, `SOL_RPC_URL`, `POLYGON_RPC_URL` | RPC link (NodeReal, Helius) |
| `BSC_COLLECTION_WALLET`, `SOL_COLLECTION_WALLET`, `POLYGON_COLLECTION_WALLET` | Tomar nijer wallet, jekhane deposit jabe |
| `BINANCE_API_KEY`, `BINANCE_API_SECRET`, `BINANCE_PAY_ID` | Binance Pay (key-e sudhu "Enable Reading") |
| `DEPOSIT_CONFIRMATIONS` | Default 20 |

### Withdraw
| Key | Ki |
|---|---|
| `WITHDRAWAL_WALLET_PRIVATE_KEY` | **Alada** payout wallet-er key (USDT BEP20 + ektu BNB). Faka rakhle haate pathate hobe |
| `WITHDRAWAL_GAS_MIN_BNB` | Default 0.001 |
| `WITHDRAWAL_WALLET_LOW_USDT_THRESHOLD` | Default 50 |

### Email code (OTP)
`MAIL_FROM` ar `RESEND_API_KEY`, othoba `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`.

### Icchemoto
| Key | Ki |
|---|---|
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_ADMIN_CHAT_ID` | Admin alert Telegram-e |
| `VAPID_SUBJECT`, `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY` | Push key (faka rakhle nijei banay) |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET` | Cloudflare "I am human" box |
| `TRUST_PROXY_HOPS` | Render-e 1 |
| `BNB_USD` | Finance page-e gas hisab (default 600) |
| `DEPOSITS=off` | Deposit engine bondho |

## Cloudflare (icchemoto)
1. Domain Cloudflare-e add koro, Render URL-e CNAME, proxy ON.
2. SSL/TLS → Full (strict). Bot Fight Mode ON.
3. Turnstile chaile key duita Render-e dao.

## Admin panel
`/admin`-e jao. Role: owner (sob), finance (taka dekhe, payout pathate pare na), support (player, ticket). Two-step login "Team & security" theke on koro. Upore 🇬🇧/🇮🇹 diye language.
