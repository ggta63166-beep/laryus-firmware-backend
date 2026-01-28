import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import nodemailer from "nodemailer";
import sqlite3 from "sqlite3";
import multer from "multer";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json({ limit: "2mb" }));

app.use(cors({
  origin: process.env.FRONTEND_ORIGIN || "*",
  methods: ["GET","POST"],
  allowedHeaders: ["Content-Type","Authorization"]
}));

// ===== folders =====
const UPLOAD_DIR = path.join(__dirname, "uploads");
if(!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

// static for images
app.use("/uploads", express.static(UPLOAD_DIR));

// ===== db =====
const db = new sqlite3.Database(path.join(__dirname, "db.sqlite"));

db.serialize(()=>{
  db.run(`CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE,
    password_hash TEXT,
    verified INTEGER DEFAULT 0,
    verify_code TEXT,
    verify_expires INTEGER
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS requests(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram TEXT,
    plan TEXT,
    message TEXT,
    user_email TEXT,
    created_at INTEGER
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS gallery(
    slot INTEGER PRIMARY KEY,
    url TEXT
  )`);

  // init slots 1..3
  for(let i=1;i<=3;i++){
    db.run(`INSERT OR IGNORE INTO gallery(slot,url) VALUES(?,?)`, [i,""]);
  }
});

// ===== mailer =====
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 465),
  secure: String(process.env.SMTP_SECURE || "true") === "true",
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});

async function sendMail(to, subject, html){
  await transporter.sendMail({
    from: `"Laryus Firmware" <${process.env.SMTP_USER}>`,
    to,
    subject,
    html
  });
}

// ===== auth =====
function signToken(payload){
  return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: "30d" });
}

function auth(req,res,next){
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if(!token) return res.status(401).json({error:"Нет токена"});
  try{
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  }catch(e){
    return res.status(401).json({error:"Неверный токен"});
  }
}

function isAdminEmail(email){
  return (email || "").toLowerCase() === (process.env.ADMIN_EMAIL || "").toLowerCase();
}

// ===== endpoints =====
app.get("/health",(req,res)=>res.json({ok:true}));

app.post("/auth/register",(req,res)=>{
  const {email,password} = req.body || {};
  if(!email || !password || password.length<8) return res.status(400).json({error:"Некорректные данные"});
  const code = String(Math.floor(100000 + Math.random()*900000));
  const expires = Date.now() + 15*60*1000;

  const hash = bcrypt.hashSync(password, 10);

  db.run(
    `INSERT INTO users(email,password_hash,verified,verify_code,verify_expires)
     VALUES(?,?,?,?,?)
     ON CONFLICT(email) DO UPDATE SET
       password_hash=excluded.password_hash,
       verified=0,
       verify_code=excluded.verify_code,
       verify_expires=excluded.verify_expires`,
    [email.toLowerCase(), hash, 0, code, expires],
    async (err)=>{
      if(err) return res.status(500).json({error:"DB error"});
      try{
        await sendMail(email, "Код подтверждения — Laryus Firmware", `
          <div style="font-family:Arial;line-height:1.6">
            <h2>Laryus Firmware</h2>
            <p>Ваш код подтверждения:</p>
            <div style="font-size:26px;font-weight:800;letter-spacing:2px">${code}</div>
            <p style="color:#666">Код действует 15 минут.</p>
          </div>
        `);
        res.json({ok:true});
      }catch(e){
        res.status(500).json({error:"Ошибка отправки email. Проверь SMTP."});
      }
    }
  );
});

app.post("/auth/verify",(req,res)=>{
  const {email,code} = req.body || {};
  if(!email || !code) return res.status(400).json({error:"Нет данных"});

  db.get(`SELECT * FROM users WHERE email=?`, [email.toLowerCase()], (err,row)=>{
    if(err || !row) return res.status(400).json({error:"Пользователь не найден"});
    if(String(row.verify_code) !== String(code)) return res.status(400).json({error:"Неверный код"});
    if(Number(row.verify_expires) < Date.now()) return res.status(400).json({error:"Код истёк"});

    db.run(`UPDATE users SET verified=1, verify_code=NULL, verify_expires=NULL WHERE email=?`, [email.toLowerCase()], (e2)=>{
      if(e2) return res.status(500).json({error:"DB error"});
      const token = signToken({ email: row.email, isAdmin: isAdminEmail(row.email) });
      res.json({token, email: row.email, isAdmin: isAdminEmail(row.email)});
    });
  });
});

app.post("/auth/login",(req,res)=>{
  const {email,password} = req.body || {};
  if(!email || !password) return res.status(400).json({error:"Нет данных"});

  db.get(`SELECT * FROM users WHERE email=?`, [email.toLowerCase()], (err,row)=>{
    if(err || !row) return res.status(400).json({error:"Неверный email/пароль"});
    if(!row.verified) return res.status(403).json({error:"Подтвердите email кодом"});
    const ok = bcrypt.compareSync(password, row.password_hash);
    if(!ok) return res.status(400).json({error:"Неверный email/пароль"});

    const token = signToken({ email: row.email, isAdmin: isAdminEmail(row.email) });
    res.json({token, email: row.email, isAdmin: isAdminEmail(row.email)});
  });
});

// Requests
app.post("/requests", (req,res)=>{
  const {telegram, plan, message} = req.body || {};
  if(!telegram || !plan || !message) return res.status(400).json({error:"Заполните поля"});

  // optional auth
  let userEmail = null;
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if(token){
    try{
      const u = jwt.verify(token, process.env.JWT_SECRET);
      userEmail = u.email || null;
    }catch(e){}
  }

  const created = Date.now();

  db.run(
    `INSERT INTO requests(telegram,plan,message,user_email,created_at) VALUES(?,?,?,?,?)`,
    [telegram, plan, message, userEmail, created],
    async (err)=>{
      if(err) return res.status(500).json({error:"DB error"});

      // send to admin email
      try{
        const admin = process.env.ADMIN_EMAIL;
        await sendMail(admin, "Новая заявка — Laryus Firmware", `
          <div style="font-family:Arial;line-height:1.6">
            <h2>Новая заявка</h2>
            <p><b>Telegram:</b> ${telegram}</p>
            <p><b>Тариф:</b> ${plan}</p>
            <p><b>Пользователь:</b> ${userEmail || "не авторизован"}</p>
            <p><b>Сообщение:</b></p>
            <div style="padding:12px;border:1px solid #ddd;border-radius:10px">${String(message).replaceAll("<","&lt;")}</div>
          </div>
        `);
      }catch(e){
        // не ломаем заявку если письмо не ушло
      }

      res.json({ok:true});
    }
  );
});

// Gallery
app.get("/gallery",(req,res)=>{
  db.all(`SELECT slot,url FROM gallery ORDER BY slot ASC`, (err,rows)=>{
    if(err) return res.status(500).json({error:"DB error"});
    const images = rows.map(r=>r.url || "");
    res.json({images});
  });
});

const storage = multer.diskStorage({
  destination: (req,file,cb)=>cb(null, UPLOAD_DIR),
  filename: (req,file,cb)=>{
    const ext = path.extname(file.originalname || ".jpg").toLowerCase();
    cb(null, `img_${Date.now()}${ext}`);
  }
});
const upload = multer({
  storage,
  limits:{ fileSize: 5*1024*1024 }
});

app.post("/gallery/upload", auth, upload.single("image"), (req,res)=>{
  if(!req.user?.isAdmin) return res.status(403).json({error:"Только админ"});
  const slot = Number(req.body.slot || 0);
  if(![1,2,3].includes(slot)) return res.status(400).json({error:"Неверный slot"});
  if(!req.file) return res.status(400).json({error:"Нет файла"});

  const url = `/uploads/${req.file.filename}`;

  db.run(`UPDATE gallery SET url=? WHERE slot=?`, [url, slot], (err)=>{
    if(err) return res.status(500).json({error:"DB error"});
    res.json({ok:true, url});
  });
});

app.listen(process.env.PORT || 8080, ()=>{
  console.log("Backend running on port", process.env.PORT || 8080);
});
