'use strict';
require('dotenv').config();
const express=require('express');
const {Pool}=require('pg');
const crypto=require('crypto');
const jwt=require('jsonwebtoken');
const rateLimit=require('express-rate-limit');
const helmet=require('helmet');

const PORT=process.env.PORT||3000;
const DATABASE_URL=process.env.DATABASE_URL;
const BOT_TOKEN=(process.env.BOT_TOKEN||'').trim();
const BOT_USERNAME=(process.env.BOT_USERNAME||'Dogs2EarningBot').replace(/^@/,'');
const FRONTEND_URL=(process.env.FRONTEND_URL||'https://dhrutivirani907-blip.github.io/-DOGS-2/').replace(/\/$/,'');
const FRONTEND_ORIGIN=new URL(FRONTEND_URL).origin;
const APP_URL=(process.env.APP_URL||'https://dogs-2-gomn.onrender.com').replace(/\/$/,'');
const ADMIN_PASSWORD=process.env.ADMIN_PASSWORD;
const ADMIN_TELEGRAM_ID=String(process.env.ADMIN_TELEGRAM_ID||'8163641894');
const ADMIN_JWT_SECRET=process.env.ADMIN_JWT_SECRET||'';
const WEBHOOK_SECRET=process.env.TELEGRAM_WEBHOOK_SECRET||'';
if(!DATABASE_URL)console.error('DATABASE_URL is not configured in Render environment variables.');

const app=express();
app.set('trust proxy',1);
app.use(helmet({contentSecurityPolicy:false,crossOriginEmbedderPolicy:false}));
app.use(express.json({limit:'2mb'}));
app.use((req,res,next)=>{
 const origin=req.headers.origin;
 if(origin===FRONTEND_ORIGIN){
  res.setHeader('Access-Control-Allow-Origin',origin);
  res.setHeader('Vary','Origin');
  res.setHeader('Access-Control-Allow-Headers','Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods','GET, POST, OPTIONS');
 }
 if(req.method==='OPTIONS')return res.sendStatus(204);
 next();
});
const pool=new Pool({connectionString:DATABASE_URL,ssl:process.env.PGSSL==='false'?false:{rejectUnauthorized:false},max:5,idleTimeoutMillis:30000,connectionTimeoutMillis:10000});
const apiLimit=rateLimit({windowMs:60_000,limit:100,standardHeaders:true,legacyHeaders:false});
app.use('/api',apiLimit);

async function db(sql,args=[]){return pool.query(sql,args)}
async function initDb(){
 await db(`CREATE TABLE IF NOT EXISTS users(
 telegram_id BIGINT PRIMARY KEY, public_id TEXT UNIQUE NOT NULL, username TEXT, first_name TEXT,
 balance BIGINT NOT NULL DEFAULT 0, referral_code TEXT UNIQUE NOT NULL, referred_by BIGINT REFERENCES users(telegram_id),
 referral_count INTEGER NOT NULL DEFAULT 0, is_banned BOOLEAN NOT NULL DEFAULT FALSE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await db(`CREATE TABLE IF NOT EXISTS reward_events(
 id BIGSERIAL PRIMARY KEY, telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
 kind TEXT NOT NULL, reward BIGINT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await db(`CREATE INDEX IF NOT EXISTS reward_events_user_kind_date ON reward_events(telegram_id,kind,created_at)`);
 await db(`CREATE TABLE IF NOT EXISTS withdrawals(
 id BIGSERIAL PRIMARY KEY, telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
 amount BIGINT NOT NULL, wallet TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
 admin_note TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await db(`CREATE TABLE IF NOT EXISTS join_tasks(
 id BIGSERIAL PRIMARY KEY, title TEXT NOT NULL, url TEXT NOT NULL, reward BIGINT NOT NULL,
 active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await db(`CREATE TABLE IF NOT EXISTS join_task_claims(
 id BIGSERIAL PRIMARY KEY, task_id BIGINT NOT NULL REFERENCES join_tasks(id),
 telegram_id BIGINT NOT NULL REFERENCES users(telegram_id), reward BIGINT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(task_id,telegram_id))`);
 await db(`CREATE TABLE IF NOT EXISTS custom_tasks(
 id BIGSERIAL PRIMARY KEY, title TEXT NOT NULL, url TEXT NOT NULL, requirements TEXT NOT NULL,
 reward BIGINT NOT NULL CHECK(reward > 0), active BOOLEAN NOT NULL DEFAULT TRUE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await db(`CREATE TABLE IF NOT EXISTS custom_task_submissions(
 id BIGSERIAL PRIMARY KEY, task_id BIGINT NOT NULL REFERENCES custom_tasks(id),
 telegram_id BIGINT NOT NULL REFERENCES users(telegram_id), referral_link TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
 reject_reason TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 reviewed_at TIMESTAMPTZ, UNIQUE(task_id,telegram_id))`);
 await db(`CREATE INDEX IF NOT EXISTS custom_task_submissions_status ON custom_task_submissions(status,created_at)`);
}
function publicId(){return crypto.randomBytes(5).toString('hex').toUpperCase().slice(0,10)}
function referralCode(){return crypto.randomBytes(6).toString('hex')}
function parseInitData(raw){
 if(!BOT_TOKEN)throw new Error('BOT_TOKEN is not configured');
 const p=new URLSearchParams(raw||'');const hash=p.get('hash');
 if(!hash||!/^[a-f0-9]{64}$/i.test(hash))throw new Error('Telegram login data is missing. Close and reopen the Mini App in Telegram.');
 p.delete('hash');p.delete('signature');
 const data=[...p.entries()].sort(([a],[b])=>a.localeCompare(b)).map(([k,v])=>`${k}=${v}`).join('\n');
 const secret=crypto.createHmac('sha256','WebAppData').update(BOT_TOKEN).digest();
 const calc=crypto.createHmac('sha256',secret).update(data).digest('hex');
 const a=Buffer.from(calc,'hex'),b=Buffer.from(hash,'hex');
 if(a.length!==b.length||!crypto.timingSafeEqual(a,b))throw new Error('Telegram authentication failed. Check that Render BOT_TOKEN belongs to this Mini App bot.');
 const authDate=Number(p.get('auth_date')||0);
 if(!authDate||authDate>Date.now()/1000+60||Date.now()/1000-authDate>86400)throw new Error('Telegram session expired. Close and reopen the Mini App.');
 let user={};try{user=JSON.parse(p.get('user')||'{}')}catch(e){throw new Error('Telegram user data is invalid. Reopen the Mini App.')}
 if(!user.id)throw new Error('Telegram user missing. Reopen the Mini App from Telegram.');
 return {user,startParam:p.get('start_param')||''};
}
async function auth(req,res,next){
 try{const h=req.headers.authorization||'';if(!h.startsWith('tma '))return res.status(401).json({error:'Telegram login required'});const v=parseInitData(h.slice(4));const user=await getOrCreateUser(v.user,v.startParam);if(user.is_banned)return res.status(403).json({error:'Your account is restricted'});req.tgUser=v.user;req.user=user;next()}catch(e){res.status(401).json({error:e.message})}
}
async function getOrCreateUser(tg, startParam){
 const id=String(tg.id);
 let q=await db('SELECT * FROM users WHERE telegram_id=$1',[id]);
 if(q.rowCount)return q.rows[0];
 const code=referralCode(),pid=publicId();let referrer=null;
 if(startParam.startsWith('ref_')){const rc=startParam.slice(4);const r=await db('SELECT telegram_id FROM users WHERE referral_code=$1',[rc]);if(r.rowCount&&String(r.rows[0].telegram_id)!==id)referrer=r.rows[0].telegram_id}
 const client=await pool.connect();
 try{await client.query('BEGIN');
 const ins=await client.query(`INSERT INTO users(telegram_id,public_id,username,first_name,referral_code,referred_by)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(telegram_id) DO NOTHING RETURNING *`,
 [id,pid,tg.username||null,tg.first_name||'DOGS User',code,referrer]);
 if(ins.rowCount&&referrer){await client.query('UPDATE users SET balance=balance+200,referral_count=referral_count+1 WHERE telegram_id=$1',[referrer]);await client.query("INSERT INTO reward_events(telegram_id,kind,reward) VALUES($1,'referral',200)",[referrer])}
 await client.query('COMMIT');
 }catch(e){await client.query('ROLLBACK');throw e}finally{client.release()}
 q=await db('SELECT * FROM users WHERE telegram_id=$1',[id]);return q.rows[0];
}
function dateCount(rows,kind){return Number(rows.rows.find(x=>x.kind===kind)?.count||0)}
async function statsFor(id){
 const q=await db(`SELECT kind,COUNT(*)::int AS count,MAX(created_at) AS last_at FROM reward_events
 WHERE telegram_id=$1 AND created_at >= date_trunc('day',NOW()) GROUP BY kind`,[id]);
 const video=dateCount(q,'video'),task=dateCount(q,'task_ad');
 const videoLast=q.rows.find(x=>x.kind==='video')?.last_at;
 const taskLast=q.rows.find(x=>x.kind==='task_ad')?.last_at;
 const wait=(last,seconds)=>last?Math.max(0,seconds-Math.floor((Date.now()-new Date(last).getTime())/1000)):0;
 return {videoCount:video,taskCount:task,videoWait:wait(videoLast,60),taskWait:wait(taskLast,30)};
}
function userView(u){return {publicId:u.public_id,balance:Number(u.balance),referralCount:Number(u.referral_count),referralLink:`https://t.me/${BOT_USERNAME}?startapp=ref_${u.referral_code}`,firstName:u.first_name,username:u.username}}
async function current(req){const q=await db('SELECT * FROM users WHERE telegram_id=$1',[req.user.telegram_id]);return q.rows[0]}
async function grant(req,kind,reward,limit,cooldown){
 const id=req.user.telegram_id,client=await pool.connect();
 try{await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock($1)',[String(id).slice(-8)]);
 const count=await client.query(`SELECT COUNT(*)::int AS n,MAX(created_at) AS last_at FROM reward_events WHERE telegram_id=$1 AND kind=$2 AND created_at>=date_trunc('day',NOW())`,[id,kind]);
 if(Number(count.rows[0].n)>=limit)throw new Error('Daily limit reached');
 if(count.rows[0].last_at&&Date.now()-new Date(count.rows[0].last_at).getTime()<cooldown*1000)throw new Error('Please wait for cooldown to finish');
 await client.query('INSERT INTO reward_events(telegram_id,kind,reward) VALUES($1,$2,$3)',[id,kind,reward]);
 await client.query('UPDATE users SET balance=balance+$2 WHERE telegram_id=$1',[id,reward]);
 await client.query('COMMIT');
 }catch(e){await client.query('ROLLBACK');throw e}finally{client.release()}
 const u=await current(req);return {user:userView(u),stats:await statsFor(id)};
}
app.get('/api/health',async(req,res)=>{try{await db('SELECT 1');res.json({ok:true,service:'DOGS 2 API',database:'connected'})}catch(e){res.status(503).json({ok:false,error:'database unavailable'})}});
app.get('/api/me',auth,async(req,res)=>{const u=await current(req);res.json({user:userView(u),stats:await statsFor(req.user.telegram_id)})});
app.post('/api/rewards/video',auth,async(req,res)=>{try{res.json(await grant(req,'video',20,5,60))}catch(e){res.status(400).json({error:e.message})}});
app.post('/api/rewards/task-ad',auth,async(req,res)=>{try{res.json(await grant(req,'task_ad',10,20,30))}catch(e){res.status(400).json({error:e.message})}});
app.get('/api/tasks',auth,async(req,res)=>{const [q,c]=await Promise.all([
 db('SELECT id,title,url,reward FROM join_tasks WHERE active=true ORDER BY created_at DESC'),
 db(`SELECT t.id,t.title,t.url,t.requirements,t.reward,s.status,s.reject_reason,s.referral_link
 FROM custom_tasks t LEFT JOIN custom_task_submissions s ON s.task_id=t.id AND s.telegram_id=$1
 WHERE t.active=true ORDER BY t.created_at DESC`,[req.user.telegram_id])
]);res.json({tasks:q.rows,customTasks:c.rows})});
app.post('/api/custom-tasks/:id/submit',auth,async(req,res)=>{
 const id=Number(req.params.id),link=String(req.body.referralLink||'').trim();
 if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:'Invalid task'});
 if(!/^https:\/\/.{5,2040}$/i.test(link))return res.status(400).json({error:'Enter a valid HTTPS referral link'});
 try{
  const t=await db('SELECT id FROM custom_tasks WHERE id=$1 AND active=true',[id]);
  if(!t.rowCount)return res.status(404).json({error:'Task is no longer available'});
  const q=await db(`INSERT INTO custom_task_submissions(task_id,telegram_id,referral_link,status,reject_reason,reviewed_at)
   VALUES($1,$2,$3,'pending',NULL,NULL)
   ON CONFLICT(task_id,telegram_id) DO UPDATE SET referral_link=EXCLUDED.referral_link,status='pending',reject_reason=NULL,created_at=NOW(),reviewed_at=NULL
   WHERE custom_task_submissions.status='rejected'
   RETURNING id,status`,[id,req.user.telegram_id,link]);
  if(!q.rowCount)return res.status(409).json({error:'You have already submitted this task or it is under review'});
  res.json({ok:true,status:q.rows[0].status});
 }catch(e){res.status(400).json({error:e.message})}
});
app.post('/api/tasks/:id/claim',auth,async(req,res)=>{const id=Number(req.params.id);const c=await pool.connect();try{await c.query('BEGIN');const t=await c.query('SELECT * FROM join_tasks WHERE id=$1 AND active=true FOR UPDATE',[id]);if(!t.rowCount)throw new Error('Task not found');const ins=await c.query('INSERT INTO join_task_claims(task_id,telegram_id,reward) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING id',[id,req.user.telegram_id,t.rows[0].reward]);if(!ins.rowCount)throw new Error('You already claimed this task');await c.query('UPDATE users SET balance=balance+$2 WHERE telegram_id=$1',[req.user.telegram_id,t.rows[0].reward]);await c.query("INSERT INTO reward_events(telegram_id,kind,reward) VALUES($1,'join_task',$2)",[req.user.telegram_id,t.rows[0].reward]);await c.query('COMMIT');const u=await current(req);res.json({ok:true,user:userView(u),stats:await statsFor(req.user.telegram_id)})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
function validTonAddress(s){return /^(?:EQ|UQ)[A-Za-z0-9_-]{46}$/.test(s)||/^0:[0-9a-fA-F]{64}$/.test(s)}
app.get('/api/withdrawals',auth,async(req,res)=>{const q=await db('SELECT id,amount,wallet,status,created_at FROM withdrawals WHERE telegram_id=$1 ORDER BY created_at DESC LIMIT 50',[req.user.telegram_id]);res.json({withdrawals:q.rows.map(x=>({id:x.id,amount:Number(x.amount),wallet:x.wallet,status:x.status,createdAt:x.created_at}))})});
app.post('/api/withdrawals',auth,async(req,res)=>{const amount=Number(req.body.amount),wallet=String(req.body.wallet||'').trim();if(!Number.isSafeInteger(amount)||amount<500)return res.status(400).json({error:'Minimum withdrawal is 500 DOGS'});if(!validTonAddress(wallet))return res.status(400).json({error:'Enter a valid TON Mainnet wallet address'});const c=await pool.connect();try{await c.query('BEGIN');const u=await c.query('SELECT balance FROM users WHERE telegram_id=$1 FOR UPDATE',[req.user.telegram_id]);if(Number(u.rows[0].balance)<amount)throw new Error('Insufficient DOGS balance');await c.query('UPDATE users SET balance=balance-$2 WHERE telegram_id=$1',[req.user.telegram_id,amount]);await c.query("INSERT INTO withdrawals(telegram_id,amount,wallet,status) VALUES($1,$2,$3,'pending')",[req.user.telegram_id,amount,wallet]);await c.query('COMMIT');const user=await current(req);res.json({ok:true,user:userView(user),stats:await statsFor(req.user.telegram_id)})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
function adminAuth(req,res,next){try{const h=req.headers.authorization||'';if(!h.startsWith('Bearer '))throw new Error();const p=jwt.verify(h.slice(7),ADMIN_JWT_SECRET);if(p.role!=='admin')throw new Error();req.admin=true;next()}catch(e){res.status(401).json({error:'Admin login required'})}}
app.post('/api/admin/login',(req,res)=>{if(!ADMIN_PASSWORD||!ADMIN_JWT_SECRET)return res.status(503).json({error:'Set ADMIN_PASSWORD and ADMIN_JWT_SECRET in Render'});const supplied=crypto.createHash('sha256').update(String(req.body.password||'')).digest();const expected=crypto.createHash('sha256').update(ADMIN_PASSWORD).digest();if(!crypto.timingSafeEqual(supplied,expected))return res.status(401).json({error:'Incorrect password'});res.json({token:jwt.sign({role:'admin'},ADMIN_JWT_SECRET,{expiresIn:'8h'})})});
app.get('/api/admin/stats',adminAuth,async(req,res)=>{const [u,v,t,w,p]=await Promise.all([db('SELECT COUNT(*)::int n FROM users'),db("SELECT COUNT(*)::int n FROM reward_events WHERE kind IN ('video','task_ad')"),db("SELECT COUNT(*)::int n FROM reward_events WHERE kind IN ('task_ad','join_task','custom_task')"),db('SELECT COUNT(*)::int n FROM withdrawals'),db("SELECT COALESCE(SUM(amount),0)::bigint n FROM withdrawals WHERE status='completed'")]);res.json({users:u.rows[0].n,videoAds:v.rows[0].n,completedTasks:t.rows[0].n,withdrawals:w.rows[0].n,paid:Number(p.rows[0].n)})});
app.get('/api/admin/withdrawals',adminAuth,async(req,res)=>{const q=await db(`SELECT w.*,u.public_id,u.username FROM withdrawals w JOIN users u USING(telegram_id) ORDER BY w.created_at DESC LIMIT 200`);res.json({withdrawals:q.rows.map(x=>({id:x.id,amount:Number(x.amount),wallet:x.wallet,status:x.status,createdAt:x.created_at,userId:x.public_id,telegramId:String(x.telegram_id),username:x.username}))})});
app.post('/api/admin/withdrawals/:id/status',adminAuth,async(req,res)=>{const status=String(req.body.status||'');if(!['pending','completed','rejected'].includes(status))return res.status(400).json({error:'Invalid status'});const c=await pool.connect();try{await c.query('BEGIN');const q=await c.query('SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE',[req.params.id]);if(!q.rowCount)throw new Error('Withdrawal not found');const old=q.rows[0].status;if(old==='completed')throw new Error('Completed withdrawals cannot be changed');if(old==='rejected'&&status!=='rejected')throw new Error('Rejected withdrawals cannot be reopened');if(old==='pending'&&status==='rejected')await c.query('UPDATE users SET balance=balance+$2 WHERE telegram_id=$1',[q.rows[0].telegram_id,q.rows[0].amount]);await c.query('UPDATE withdrawals SET status=$2,updated_at=NOW() WHERE id=$1',[req.params.id,status]);await c.query('COMMIT');res.json({ok:true})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.post('/api/admin/custom-tasks',adminAuth,async(req,res)=>{
 const title=String(req.body.title||'').trim(),url=String(req.body.url||'').trim(),requirements=String(req.body.requirements||'').trim(),reward=Number(req.body.reward);
 if(!title||title.length>120||!/^https:\/\/.{5,2040}$/i.test(url)||!requirements||requirements.length>5000||!Number.isSafeInteger(reward)||reward<1)
  return res.status(400).json({error:'Enter a task name, valid HTTPS URL, requirements and positive whole-number reward'});
 const q=await db('INSERT INTO custom_tasks(title,url,requirements,reward) VALUES($1,$2,$3,$4) RETURNING *',[title,url,requirements,reward]);
 res.json({task:q.rows[0]});
});
app.get('/api/admin/custom-tasks',adminAuth,async(req,res)=>{
 const q=await db('SELECT * FROM custom_tasks ORDER BY created_at DESC');
 res.json({tasks:q.rows});
});
app.post('/api/admin/custom-tasks/:id/toggle',adminAuth,async(req,res)=>{
 const q=await db('UPDATE custom_tasks SET active=NOT active WHERE id=$1 RETURNING id,active',[req.params.id]);
 if(!q.rowCount)return res.status(404).json({error:'Custom task not found'});
 res.json(q.rows[0]);
});
app.get('/api/admin/custom-submissions',adminAuth,async(req,res)=>{
 const q=await db(`SELECT s.id,s.task_id,s.telegram_id,s.referral_link,s.status,s.reject_reason,s.created_at,
 t.title,t.reward,u.public_id,u.username
 FROM custom_task_submissions s JOIN custom_tasks t ON t.id=s.task_id
 JOIN users u ON u.telegram_id=s.telegram_id
 ORDER BY CASE WHEN s.status='pending' THEN 0 ELSE 1 END,s.created_at DESC LIMIT 500`);
 res.json({submissions:q.rows.map(x=>({...x,telegram_id:String(x.telegram_id),reward:Number(x.reward)}))});
});
app.post('/api/admin/custom-submissions/:id/review',adminAuth,async(req,res)=>{
 const action=String(req.body.action||''),reason=String(req.body.reason||'').trim();
 if(!['approve','reject'].includes(action))return res.status(400).json({error:'Choose approve or reject'});
 if(action==='reject'&&(!reason||reason.length>1000))return res.status(400).json({error:'Enter a rejection reason (maximum 1000 characters)'});
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const q=await c.query(`SELECT s.*,t.reward FROM custom_task_submissions s JOIN custom_tasks t ON t.id=s.task_id WHERE s.id=$1 FOR UPDATE OF s`,[req.params.id]);
  if(!q.rowCount)throw new Error('Submission not found');
  const sub=q.rows[0];
  if(sub.status!=='pending')throw new Error('This submission has already been reviewed');
  if(action==='approve'){
   await c.query('UPDATE users SET balance=balance+$2 WHERE telegram_id=$1',[sub.telegram_id,sub.reward]);
   await c.query("INSERT INTO reward_events(telegram_id,kind,reward) VALUES($1,'custom_task',$2)",[sub.telegram_id,sub.reward]);
   await c.query("UPDATE custom_task_submissions SET status='approved',reject_reason=NULL,reviewed_at=NOW() WHERE id=$1",[sub.id]);
  }else{
   await c.query("UPDATE custom_task_submissions SET status='rejected',reject_reason=$2,reviewed_at=NOW() WHERE id=$1",[sub.id,reason]);
  }
  await c.query('COMMIT');res.json({ok:true,status:action==='approve'?'approved':'rejected'});
 }catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}
});
app.post('/api/admin/tasks',adminAuth,async(req,res)=>{const title=String(req.body.title||'').trim(),url=String(req.body.url||'').trim(),reward=Number(req.body.reward);if(!title||!/^https:\/\/t\.me\//.test(url)||!Number.isSafeInteger(reward)||reward<1)return res.status(400).json({error:'Enter title, valid https://t.me/ link and positive whole-number reward'});const q=await db('INSERT INTO join_tasks(title,url,reward) VALUES($1,$2,$3) RETURNING *',[title,url,reward]);res.json({task:q.rows[0]})});
app.get('/api/admin/tasks',adminAuth,async(req,res)=>{const q=await db('SELECT * FROM join_tasks ORDER BY created_at DESC');res.json({tasks:q.rows})});
app.post('/api/admin/tasks/:id/toggle',adminAuth,async(req,res)=>{const q=await db('UPDATE join_tasks SET active=NOT active WHERE id=$1 RETURNING id,active',[req.params.id]);if(!q.rowCount)return res.status(404).json({error:'Task not found'});res.json(q.rows[0])});
app.post('/api/admin/users/ban',adminAuth,async(req,res)=>{const id=String(req.body.telegramId||'');if(!/^\d+$/.test(id)||id===ADMIN_TELEGRAM_ID)return res.status(400).json({error:'Invalid user ID'});const q=await db('UPDATE users SET is_banned=true WHERE telegram_id::text=$1 OR public_id=$1 RETURNING telegram_id',[id]);res.json({ok:!!q.rowCount})});
app.post('/api/admin/users/unban',adminAuth,async(req,res)=>{const id=String(req.body.telegramId||'');if(!/^\d+$/.test(id))return res.status(400).json({error:'Invalid user ID'});const q=await db('UPDATE users SET is_banned=false WHERE telegram_id=$1 RETURNING telegram_id',[id]);res.json({ok:!!q.rowCount})});
async function telegram(method,payload){if(!BOT_TOKEN)throw new Error('BOT_TOKEN not configured');const r=await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload)});const j=await r.json();if(!j.ok)throw new Error(j.description||'Telegram API error');return j}
app.post('/api/admin/broadcast',adminAuth,async(req,res)=>{const text=String(req.body.text||'').trim(),image=String(req.body.imageUrl||'').trim();if(!text&&!image)return res.status(400).json({error:'Enter message text or image URL'});if(image&&!/^https:\/\/.+/.test(image))return res.status(400).json({error:'Image must be an HTTPS URL'});const q=await db('SELECT telegram_id FROM users WHERE is_banned=false');let sent=0,failed=0;for(const u of q.rows){try{if(image)await telegram('sendPhoto',{chat_id:String(u.telegram_id),photo:image,caption:text||undefined});else await telegram('sendMessage',{chat_id:String(u.telegram_id),text,disable_web_page_preview:true});sent++}catch(e){failed++}await new Promise(r=>setTimeout(r,35))}res.json({ok:true,sent,failed})});
app.post('/telegram/webhook',async(req,res)=>{if(WEBHOOK_SECRET&&req.headers['x-telegram-bot-api-secret-token']!==WEBHOOK_SECRET)return res.sendStatus(403);res.sendStatus(200);try{const m=req.body?.message;if(m?.text?.startsWith('/start')){const param=(m.text.split(' ')[1]||'');const text='Welcome to $DOGS$ 2! Open the Mini App to earn DOGS rewards.';await telegram('sendMessage',{chat_id:m.chat.id,text,reply_markup:{inline_keyboard:[[{text:'Open $DOGS$ 2',web_app:{url:FRONTEND_URL}}]]}})}}catch(e){console.error('Webhook message error:',e.message)}});
app.get('/api/admin/setup-webhook',async(req,res)=>{if(!req.query.key||req.query.key!==process.env.WEBHOOK_SETUP_KEY)return res.sendStatus(403);try{const r=await telegram('setWebhook',{url:APP_URL+'/telegram/webhook',secret_token:WEBHOOK_SECRET||undefined,allowed_updates:['message']});res.json(r)}catch(e){res.status(400).json({error:e.message})}});
const adminHtml=`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>DOGS 2 Admin</title><style>
*{box-sizing:border-box}body{margin:0;background:#071426;color:#eef6ff;font:14px system-ui}.wrap{max-width:1100px;margin:auto;padding:24px}.panel{background:#10243b;border:1px solid #254563;border-radius:18px;padding:18px;margin:14px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.stat{background:#0a1a2d;border:1px solid #284866;border-radius:14px;padding:15px}.stat small{display:block;color:#9db7d2}.stat b{font-size:25px;display:block;margin-top:7px}.field{width:100%;padding:12px;border-radius:10px;background:#08182a;border:1px solid #31516e;color:white;margin:7px 0 12px}.btn{background:linear-gradient(90deg,#1687f6,#34b8ff);border:0;color:white;font-weight:800;padding:10px 14px;border-radius:10px;cursor:pointer;margin:3px}.btn.gray{background:#284560}.btn.red{background:#bd4059}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.muted{color:#91abc6;font-size:12px}table{width:100%;border-collapse:collapse;min-width:680px}td,th{text-align:left;padding:10px;border-bottom:1px solid #29435e;font-size:12px}th{color:#91b7da}.scroll{overflow:auto}h1{margin:0}h2{font-size:17px}.hidden{display:none}#login{max-width:390px;margin:12vh auto}.message{color:#7ed4ff;min-height:22px}</style></head><body><div id="login" class="panel"><h1>$DOGS$ 2 Admin</h1><p class="muted">Secure administrator login</p><input id="pw" class="field" type="password" placeholder="Admin password"><button class="btn" onclick="login()">Login</button><div id="loginmsg" class="message"></div></div><main id="dash" class="wrap hidden"><div class="row" style="justify-content:space-between"><div><h1>$DOGS$ 2 Admin Panel</h1><p class="muted">Admin Telegram ID: ${ADMIN_TELEGRAM_ID}</p></div><button class="btn gray" onclick="logout()">Logout</button></div><div class="grid" id="stats"></div>
<section class="panel"><h2>Withdrawal Requests</h2><div class="scroll"><table><thead><tr><th>ID / USER</th><th>AMOUNT</th><th>TON ADDRESS</th><th>STATUS</th><th>ACTION</th></tr></thead><tbody id="wrows"></tbody></table></div></section>
<section class="panel"><h2>Create Custom Website Task</h2><p class="muted">Users complete your instructions and submit their referral link. You approve or reject each submission below.</p><input id="cttitle" class="field" placeholder="Task name"><input id="cturl" class="field" placeholder="https://website.com/register"><input id="ctreward" class="field" type="number" min="1" step="1" placeholder="DOGS reward"><textarea id="ctrequirements" class="field" rows="5" placeholder="Task requirements / instructions"></textarea><button class="btn" onclick="createCustomTask()">Create Custom Task</button><div id="customTasks"></div></section><section class="panel"><h2>Custom Task Submissions</h2><p class="muted">Approve adds the task reward to the user balance once. Reject requires a reason shown to the user.</p><div class="scroll"><table><thead><tr><th>USER / TASK</th><th>REFERRAL LINK</th><th>STATUS</th><th>REVIEW</th></tr></thead><tbody id="customSubmissions"></tbody></table></div></section><section class="panel"><h2>Create Telegram Join Task</h2><div class="row"><input id="ttitle" class="field" style="flex:2" placeholder="Task name"><input id="turl" class="field" style="flex:2" placeholder="https://t.me/channel"><input id="treward" class="field" style="width:130px" type="number" placeholder="DOGS reward"></div><button class="btn" onclick="createTask()">Create Task</button><div id="tasks"></div></section>
<section class="panel"><h2>Ban / Unban User</h2><input id="tid" class="field" placeholder="App User ID or Telegram numeric ID"><button class="btn red" onclick="ban(true)">Ban User</button><button class="btn gray" onclick="ban(false)">Unban User</button></section>
<section class="panel"><h2>Broadcast to All Users</h2><p class="muted">Image must be a publicly accessible HTTPS image URL. Telegram bot must have been started by recipients.</p><input id="image" class="field" placeholder="Image URL (optional)"><textarea id="btext" class="field" rows="4" placeholder="Broadcast message text"></textarea><button class="btn" onclick="broadcast()">Send Broadcast</button><div id="bresult" class="message"></div></section></main>
<script>let token=localStorage.getItem('dogsAdminToken')||'';const A='/api/admin';async function req(p,body){const r=await fetch(A+p,{method:body?'POST':'GET',headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},body:body?JSON.stringify(body):undefined});const j=await r.json();if(!r.ok)throw Error(j.error||'Request failed');return j}function show(){document.getElementById('login').classList.toggle('hidden',!!token);document.getElementById('dash').classList.toggle('hidden',!token);if(token)load()}async function login(){try{const r=await fetch('/api/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('pw').value})});const j=await r.json();if(!r.ok)throw Error(j.error);token=j.token;localStorage.setItem('dogsAdminToken',token);show()}catch(e){document.getElementById('loginmsg').textContent=e.message}}function logout(){token='';localStorage.removeItem('dogsAdminToken');show()}async function load(){try{const [s,w,t,ct,cs]=await Promise.all([req('/stats'),req('/withdrawals'),req('/tasks'),req('/custom-tasks'),req('/custom-submissions')]);document.getElementById('stats').innerHTML=[['Total users',s.users],['Total ads watched',s.videoAds],['Tasks completed',s.completedTasks],['Withdrawal requests',s.withdrawals],['Total paid (DOGS)',s.paid]].map(x=>'<div class="stat"><small>'+x[0]+'</small><b>'+Number(x[1]).toLocaleString()+'</b></div>').join('');document.getElementById('wrows').innerHTML=w.withdrawals.map(x=>'<tr><td>#'+x.id+'<br>'+x.userId+'<br>'+x.telegramId+'</td><td>'+x.amount.toLocaleString()+' DOGS</td><td>'+x.wallet+'</td><td>'+x.status+'</td><td><button class="btn" onclick="status('+x.id+',\\'pending\\')">Pending</button><button class="btn" onclick="status('+x.id+',\\'completed\\')">Complete</button><button class="btn red" onclick="status('+x.id+',\\'rejected\\')">Reject</button></td></tr>').join('');document.getElementById('tasks').innerHTML='<div class="scroll"><table><tbody>'+t.tasks.map(x=>'<tr><td>'+x.title+'</td><td>'+x.reward+' DOGS</td><td>'+(x.active?'Active':'Paused')+'</td><td><button class="btn gray" onclick="toggleTask('+x.id+')">Toggle</button></td></tr>').join('')+'</tbody></table></div>';
document.getElementById('customTasks').innerHTML='<div class="scroll"><table><tbody>'+ct.tasks.map(x=>'<tr><td>'+safe(x.title)+'</td><td>'+Number(x.reward).toLocaleString()+' DOGS</td><td>'+(x.active?'Active':'Paused')+'</td><td><button class="btn gray" onclick="toggleCustomTask('+x.id+')">Toggle</button></td></tr>').join('')+'</tbody></table></div>';
document.getElementById('customSubmissions').innerHTML=cs.submissions.map(x=>'<tr><td><b>'+safe(x.public_id)+'</b><br>'+safe(x.telegram_id)+'<br>'+safe(x.title)+'<br><span class="muted">Reward: '+Number(x.reward).toLocaleString()+' DOGS</span></td><td><a target="_blank" rel="noopener" href="'+safe(x.referral_link)+'">'+safe(x.referral_link)+'</a></td><td>'+safe(x.status)+(x.reject_reason?'<br><span class="muted">'+safe(x.reject_reason)+'</span>':'')+'</td><td>'+(x.status==='pending'?'<button class="btn" onclick="reviewCustom('+x.id+',\\'approve\\')">Approve</button><button class="btn red" onclick="reviewCustom('+x.id+',\\'reject\\')">Reject</button>':'—')+'</td></tr>').join('')||'<tr><td colspan="4">No submissions yet.</td></tr>'}catch(e){if(String(e.message).includes('Admin'))logout();alert(e.message)}}async function status(id,status){try{await req('/withdrawals/'+id+'/status',{status});load()}catch(e){alert(e.message)}}function safe(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function createCustomTask(){try{await req('/custom-tasks',{title:cttitle.value,url:cturl.value,reward:Number(ctreward.value),requirements:ctrequirements.value});cttitle.value='';cturl.value='';ctreward.value='';ctrequirements.value='';load()}catch(e){alert(e.message)}}
async function toggleCustomTask(id){try{await req('/custom-tasks/'+id+'/toggle',{});load()}catch(e){alert(e.message)}}
async function reviewCustom(id,action){let reason='';if(action==='reject'){reason=prompt('Enter rejection reason for the user:')||'';if(!reason.trim())return}if(action==='approve'&&!confirm('Approve this task and add its reward to the user balance?'))return;try{await req('/custom-submissions/'+id+'/review',{action,reason});load()}catch(e){alert(e.message)}}
async function createTask(){try{await req('/tasks',{title:ttitle.value,url:turl.value,reward:Number(treward.value)});ttitle.value='';turl.value='';treward.value='';load()}catch(e){alert(e.message)}}async function toggleTask(id){await req('/tasks/'+id+'/toggle',{});load()}async function ban(v){try{await req('/users/'+(v?'ban':'unban'),{telegramId:tid.value});alert('Updated')}catch(e){alert(e.message)}}async function broadcast(){const el=document.getElementById('bresult');el.textContent='Sending…';try{const r=await req('/broadcast',{text:btext.value,imageUrl:image.value});el.textContent='Sent: '+r.sent+' | Failed: '+r.failed}catch(e){el.textContent=e.message}}show();</script></body></html>`;
app.get('/admin',(req,res)=>res.type('html').send(adminHtml));
app.get('/',(req,res)=>res.type('text').send('DOGS 2 API is running.'));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:'Internal server error'})});
initDb().then(()=>app.listen(PORT,()=>console.log(`DOGS 2 API listening on ${PORT}`))).catch(e=>{console.error('Database initialization failed:',e);process.exit(1)});
