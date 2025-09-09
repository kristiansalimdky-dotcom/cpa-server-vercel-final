import express from 'express';
import crypto from 'crypto';
import helmet from 'helmet';
import Database from 'better-sqlite3';
import dotenv from 'dotenv';
dotenv.config();

const app = express();
app.use(helmet());
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const PORT = process.env.PORT || 3000;
const AFF_SECRET = process.env.AFF_SECRET || 'secret_token_for_postback_verify';
const BASE_SHOPEE = process.env.BASE_SHOPEE || 'https://www.tokopedia.com/herbalindo86';

const db = new Database('clicks.db');
db.exec(`CREATE TABLE IF NOT EXISTS clicks(
  click_id TEXT PRIMARY KEY,
  aff TEXT,
  target TEXT,
  ip TEXT,
  ua TEXT,
  ts INTEGER,
  converted INTEGER DEFAULT 0,
  conv_ts INTEGER,
  amount REAL,
  txid TEXT
);`);

function newClickId(){ return crypto.randomBytes(10).toString('hex'); }

app.get('/r', (req, res) => {
  const aff = req.query.aff || 'unknown';
  const target = req.query.target || 'default';
  const click_id = newClickId();
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  const ua = req.get('User-Agent') || '';
  const ts = Date.now();

  db.prepare('INSERT INTO clicks(click_id, aff, target, ip, ua, ts) VALUES (?,?,?,?,?,?)')
    .run(click_id, aff, target, ip, ua, ts);

  const affiliateUrl = `${BASE_SHOPEE}/${encodeURIComponent(target)}?affid=${encodeURIComponent(aff)}&click_id=${encodeURIComponent(click_id)}&utm_source=social&utm_medium=bio`;
  return res.redirect(affiliateUrl);
});

app.post('/postback', (req, res) => {
  const params = Object.assign({}, req.query, req.body);
  const { click_id, status, amount, tx, sig } = params;

  if(!click_id) return res.status(400).send('missing click_id');
  if(!sig) return res.status(403).send('missing signature');

  const h = crypto.createHmac('sha256', AFF_SECRET).update(`${click_id}|${status}`).digest('hex');
  if(h !== sig) return res.status(403).send('invalid signature');

  const row = db.prepare('SELECT * FROM clicks WHERE click_id = ?').get(click_id);
  if(!row) return res.status(404).send('click not found');

  db.prepare('UPDATE clicks SET converted = 1, conv_ts = ?, amount = ?, txid = ? WHERE click_id = ?')
    .run(Date.now(), amount || null, tx || null, click_id);

  console.log('Conversion recorded for', click_id, 'tx=', tx, 'amount=', amount);
  res.send('ok');
});

app.listen(PORT, () => console.log(`Redirect server running on port ${PORT}`));
