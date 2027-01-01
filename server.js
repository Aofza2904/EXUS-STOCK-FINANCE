import express from 'express';
import pg from 'pg';
import bcrypt from 'bcryptjs';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : undefined });
const PgStore = connectPgSimple(session);
const PORT = process.env.PORT || 3000;

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '30kb' }));
app.use(session({
  store: new PgStore({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  name: 'nexus.sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', maxAge: 8 * 60 * 60 * 1000 }
}));
app.use((req, res, next) => {
  if (['POST','PUT','PATCH','DELETE'].includes(req.method) && req.session.user) {
    const origin = req.get('origin');
    if (origin && origin !== `${req.protocol}://${req.get('host')}`) return res.status(403).json({ error: 'คำขอไม่ผ่านการตรวจสอบแหล่งที่มา' });
  }
  next();
});
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false, message: { error: 'ทำรายการบ่อยเกินไป กรุณาลองใหม่ภายหลัง' } });
const clean = v => String(v ?? '').trim();
const fail = (res, status, error) => res.status(status).json({ error });
const userView = u => ({ id: u.id, email: u.email, displayName: u.display_name, role: u.role, active: u.active });
const requireAuth = (req,res,next) => req.session.user ? next() : fail(res,401,'กรุณาเข้าสู่ระบบ');
const requireStaff = (req,res,next) => requireAuth(req,res,()=>['owner','admin','staff'].includes(req.session.user.role) ? next() : fail(res,403,'พื้นที่นี้สำหรับเจ้าของระบบและพนักงานเท่านั้น'));
const requireOwner = (req,res,next) => requireAuth(req,res,()=>req.session.user.role === 'owner' ? next() : fail(res,403,'ต้องใช้สิทธิ์เจ้าของระบบ'));
const audit = async (req, action, entity, entityId=null, details={}) => {
  await pool.query('INSERT INTO audit_logs(actor_id,action,entity,entity_id,details) VALUES($1,$2,$3,$4,$5)',[req.session.user?.id || null,action,entity,entityId,details]);
};
app.get('/api/health', async (_req,res) => { try { await pool.query('SELECT 1'); res.json({ok:true,service:'NEXUS STOCK & FINANCE'}); } catch { fail(res,503,'ฐานข้อมูลยังไม่พร้อม'); } });

// Public registration always creates MEMBER. Role is never accepted from request input.
app.post('/api/auth/register', limiter, async (req,res) => {
  const email=clean(req.body.email).toLowerCase(), name=clean(req.body.displayName), password=String(req.body.password||'');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || name.length<2 || password.length<10) return fail(res,400,'กรุณาตรวจสอบอีเมล ชื่อ และรหัสผ่านอย่างน้อย 10 ตัวอักษร');
  try {
    const hash=await bcrypt.hash(password,12);
    const q=await pool.query("INSERT INTO users(email,password_hash,display_name,role) VALUES($1,$2,$3,'member') RETURNING id,email,display_name,role,active",[email,hash,name]);
    req.session.user=userView(q.rows[0]); res.status(201).json({user:req.session.user});
  } catch(e) { if(e.code==='23505') return fail(res,409,'อีเมลนี้มีบัญชีแล้ว'); console.error(e); fail(res,500,'ไม่สามารถสมัครสมาชิกได้'); }
});
app.post('/api/auth/login', limiter, async (req,res) => {
  const email=clean(req.body.email).toLowerCase(), password=String(req.body.password||'');
  const q=await pool.query('SELECT * FROM users WHERE email=$1',[email]); const u=q.rows[0];
  if(!u || !u.active || !(await bcrypt.compare(password,u.password_hash))) return fail(res,401,'อีเมลหรือรหัสผ่านไม่ถูกต้อง');
  if(u.role!=='member') return fail(res,403,'บัญชีนี้เป็นบัญชีพนักงาน กรุณาเข้าสู่ระบบหลังร้าน');
  req.session.regenerate(err=>{ if(err)return fail(res,500,'เข้าสู่ระบบไม่สำเร็จ'); req.session.user=userView(u); res.json({user:req.session.user}); });
});
app.post('/api/staff/login', limiter, async (req,res) => {
  const email=clean(req.body.email).toLowerCase(), password=String(req.body.password||'');
  const q=await pool.query('SELECT * FROM users WHERE email=$1',[email]); const u=q.rows[0];
  if(!u || !u.active || !(await bcrypt.compare(password,u.password_hash))) return fail(res,401,'ข้อมูลเข้าสู่ระบบไม่ถูกต้อง');
  if(!['owner','admin','staff'].includes(u.role)) return fail(res,403,'บัญชีสมาชิกไม่มีสิทธิ์เข้าหลังร้าน');
  req.session.regenerate(err=>{ if(err)return fail(res,500,'เข้าสู่ระบบไม่สำเร็จ'); req.session.user=userView(u); res.json({user:req.session.user}); });
});
app.get('/api/auth/me', requireAuth, (req,res)=>res.json({user:req.session.user}));
app.post('/api/auth/logout', requireAuth, (req,res)=>req.session.destroy(()=>{res.clearCookie('nexus.sid');res.json({ok:true});}));

// Owner-only staff provisioning. Public signup cannot assign privileged roles.
app.post('/api/admin/staff', requireOwner, async (req,res) => {
  const email=clean(req.body.email).toLowerCase(), name=clean(req.body.displayName), password=String(req.body.password||''), role=req.body.role;
  if(!['admin','staff'].includes(role) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || name.length<2 || password.length<12) return fail(res,400,'ข้อมูลไม่ถูกต้อง หรือรหัสผ่านต้องมีอย่างน้อย 12 ตัวอักษร');
  try { const hash=await bcrypt.hash(password,12); const q=await pool.query('INSERT INTO users(email,password_hash,display_name,role) VALUES($1,$2,$3,$4) RETURNING id,email,display_name,role,active',[email,hash,name,role]); await audit(req,'staff.created','user',q.rows[0].id,{role});res.status(201).json({user:userView(q.rows[0])}); }
  catch(e){if(e.code==='23505')return fail(res,409,'อีเมลนี้มีบัญชีแล้ว');console.error(e);fail(res,500,'สร้างบัญชีพนักงานไม่สำเร็จ');}
});
app.get('/api/admin/staff', requireOwner, async (_req,res)=>{const q=await pool.query("SELECT id,email,display_name,role,active,created_at FROM users WHERE role IN ('owner','admin','staff') ORDER BY created_at");res.json({users:q.rows});});
app.patch('/api/admin/staff/:id', requireOwner, async (req,res)=>{
  const {active,role}=req.body;if(role!==undefined&&!['admin','staff'].includes(role))return fail(res,400,'ไม่สามารถเปลี่ยนเป็น role นี้ได้');
  const q=await pool.query("UPDATE users SET active=COALESCE($1,active),role=COALESCE($2,role),updated_at=now() WHERE id=$3 AND role<>'owner' RETURNING id,email,display_name,role,active",[typeof active==='boolean'?active:null,role||null,req.params.id]);
  if(!q.rowCount)return fail(res,404,'ไม่พบบัญชีพนักงาน');await audit(req,'staff.updated','user',req.params.id,{active,role});res.json({user:userView(q.rows[0])});
});

app.get('/api/staff/overview', requireStaff, async (_req,res)=>{
 const [p,i,e]=await Promise.all([pool.query('SELECT COUNT(*)::int AS skus,COALESCE(SUM(quantity),0)::numeric AS units,COALESCE(SUM(quantity*unit_cost),0)::numeric AS stock_value FROM products'),pool.query('SELECT COALESCE(SUM(amount),0)::numeric AS total FROM finance_transactions WHERE kind=\'income\''),pool.query('SELECT COALESCE(SUM(amount),0)::numeric AS total FROM finance_transactions WHERE kind=\'expense\'')]);
 res.json({inventory:p.rows[0],income:i.rows[0].total,expense:e.rows[0].total});
});
app.get('/api/staff/products', requireStaff, async (_req,res)=>{const q=await pool.query('SELECT * FROM products ORDER BY name');res.json({products:q.rows});});
app.post('/api/staff/products', requireStaff, async (req,res)=>{
 const sku=clean(req.body.sku),name=clean(req.body.name),quantity=Number(req.body.quantity||0),unit=clean(req.body.unit||'ชิ้น'),cost=Number(req.body.unitCost||0),minimum=Number(req.body.minimumStock||0);
 if(!sku||!name||![quantity,cost,minimum].every(Number.isFinite)||quantity<0||cost<0||minimum<0)return fail(res,400,'ข้อมูลสินค้าไม่ถูกต้อง');
 try{const q=await pool.query('INSERT INTO products(sku,name,quantity,unit,unit_cost,minimum_stock) VALUES($1,$2,$3,$4,$5,$6) RETURNING *',[sku,name,quantity,unit,cost,minimum]);await audit(req,'product.created','product',q.rows[0].id);res.status(201).json({product:q.rows[0]});}catch(e){if(e.code==='23505')return fail(res,409,'SKU นี้มีแล้ว');console.error(e);fail(res,500,'บันทึกสินค้าไม่สำเร็จ');}
});
app.post('/api/staff/transactions', requireStaff, async (req,res)=>{
 const {kind,category,method,date}=req.body,note=clean(req.body.note),amount=Number(req.body.amount);
 if(!['income','expense'].includes(kind)||!note||!Number.isFinite(amount)||amount<=0)return fail(res,400,'ข้อมูลธุรกรรมไม่ถูกต้อง');
 const q=await pool.query('INSERT INTO finance_transactions(kind,category,method,transaction_date,note,amount,created_by) VALUES($1,$2,$3,COALESCE($4::date,CURRENT_DATE),$5,$6,$7) RETURNING *',[kind,clean(category),clean(method),date||null,note,amount,req.session.user.id]);await audit(req,'finance.created','finance_transaction',q.rows[0].id,{kind,amount});res.status(201).json({transaction:q.rows[0]});
});
app.get('/api/staff/transactions', requireStaff, async (_req,res)=>{const q=await pool.query('SELECT * FROM finance_transactions ORDER BY transaction_date DESC,created_at DESC LIMIT 500');res.json({transactions:q.rows});});

// Separate entry points. Member area and staff back office are not shared.
app.get('/staff', (_req,res)=>res.sendFile(path.join(__dirname,'public','staff.html')));
app.get('/member', (_req,res)=>res.sendFile(path.join(__dirname,'public','member.html')));
app.get('/', (_req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use(express.static(path.join(__dirname,'public'),{index:false}));
app.get('/api/staff/*', requireStaff, (_req,res)=>fail(res,404,'ไม่พบ API'));
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:'เกิดข้อผิดพลาดในระบบ'});});

async function bootstrap(){
 if(!process.env.DATABASE_URL)throw new Error('DATABASE_URL is required');
 if(!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length<32)throw new Error('SESSION_SECRET must be at least 32 characters');
 await pool.query(`CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,display_name TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('owner','admin','staff','member')) DEFAULT 'member',active BOOLEAN NOT NULL DEFAULT TRUE,created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
 CREATE TABLE IF NOT EXISTS products(id BIGSERIAL PRIMARY KEY,sku TEXT UNIQUE NOT NULL,name TEXT NOT NULL,quantity NUMERIC(14,3) NOT NULL DEFAULT 0 CHECK(quantity>=0),unit TEXT NOT NULL DEFAULT 'ชิ้น',unit_cost NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK(unit_cost>=0),minimum_stock NUMERIC(14,3) NOT NULL DEFAULT 0,created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
 CREATE TABLE IF NOT EXISTS finance_transactions(id BIGSERIAL PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN ('income','expense')),category TEXT,method TEXT,transaction_date DATE NOT NULL DEFAULT CURRENT_DATE,note TEXT NOT NULL,amount NUMERIC(14,2) NOT NULL CHECK(amount>0),created_by BIGINT REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT now());
 CREATE TABLE IF NOT EXISTS audit_logs(id BIGSERIAL PRIMARY KEY,actor_id BIGINT REFERENCES users(id),action TEXT NOT NULL,entity TEXT NOT NULL,entity_id TEXT,details JSONB NOT NULL DEFAULT '{}'::jsonb,created_at TIMESTAMPTZ NOT NULL DEFAULT now());`);
 const email=clean(process.env.ADMIN_EMAIL).toLowerCase(), password=process.env.ADMIN_PASSWORD, name=process.env.ADMIN_NAME||'System Owner';
 if(email && password){const exists=await pool.query('SELECT id FROM users WHERE role=\'owner\' LIMIT 1');if(!exists.rowCount){const hash=await bcrypt.hash(password,12);await pool.query("INSERT INTO users(email,password_hash,display_name,role) VALUES($1,$2,$3,'owner') ON CONFLICT(email) DO NOTHING",[email,hash,name]);}}
 app.listen(PORT,()=>console.log('NEXUS API listening on '+PORT));
}
bootstrap().catch(e=>{console.error(e);process.exit(1)});
