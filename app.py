import os, sqlite3, secrets, re, unicodedata
from flask import Flask, request, session, redirect, render_template, abort, g, Response
from PIL import Image, UnidentifiedImageError
from io import BytesIO
from werkzeug.security import generate_password_hash, check_password_hash
app=Flask(__name__)
app.secret_key=os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', MAX_CONTENT_LENGTH=6*1024*1024)
if os.environ.get('HTTPS')=='1': app.config['SESSION_COOKIE_SECURE']=True
DB=os.path.join(os.path.dirname(__file__),'chat.db')
def db():
 if 'db' not in g:
  g.db=sqlite3.connect(DB); g.db.row_factory=sqlite3.Row
 return g.db
@app.teardown_appcontext
def close(e):
 if 'db' in g: g.db.close()
with app.app_context():
 db().executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, pw TEXT NOT NULL, gender TEXT NOT NULL, verified INTEGER DEFAULT 0, banned INTEGER DEFAULT 0, admin INTEGER DEFAULT 0);
 CREATE TABLE IF NOT EXISTS profile_photos(uid INTEGER PRIMARY KEY, image BLOB NOT NULL, updated TEXT DEFAULT CURRENT_TIMESTAMP);
  CREATE TABLE IF NOT EXISTS selfies(uid INTEGER PRIMARY KEY, image BLOB, status TEXT NOT NULL, submitted TEXT DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, sender INTEGER, receiver INTEGER, body TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS blocks(uid INTEGER, other INTEGER, PRIMARY KEY(uid,other));
 CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, uid INTEGER, other INTEGER, reason TEXT);
 ''')
 cols={r['name'] for r in db().execute('PRAGMA table_info(reports)')}
 if 'status' not in cols: db().execute("ALTER TABLE reports ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'")
 if 'reviewed' not in cols: db().execute('ALTER TABLE reports ADD COLUMN reviewed TEXT')
 db().execute("UPDATE users SET verified=0 WHERE admin=0 AND (id NOT IN (SELECT uid FROM selfies WHERE status='approved') OR id NOT IN (SELECT uid FROM profile_photos))"); db().commit()
 email=os.environ.get('ADMIN_EMAIL'); pw=os.environ.get('ADMIN_PASSWORD')
 if email and pw:
  db().execute('INSERT OR IGNORE INTO users(name,email,pw,gender,verified,admin) VALUES(?,?,?,?,1,1)',('Admin',email.lower(),generate_password_hash(pw),'Admin')); db().commit()
def me():
 return db().execute('SELECT * FROM users WHERE id=? AND banned=0',(session.get('uid',0),)).fetchone()
@app.before_request
def csrf():
 if 'csrf' not in session: session['csrf']=secrets.token_urlsafe(32)
 if request.method=='POST' and not secrets.compare_digest(request.form.get('csrf',''),session['csrf']): abort(403)
@app.context_processor
def context(): return dict(csrf=session.get('csrf'), user=me())
@app.route('/',methods=['GET','POST'])
def home():
 u=me()
 if not u: return redirect('/login')
 people=db().execute('SELECT id,name,gender FROM users WHERE verified=1 AND banned=0 AND admin=0 AND id<>? AND id NOT IN (SELECT other FROM blocks WHERE uid=?) AND id NOT IN (SELECT uid FROM blocks WHERE other=?)',(u['id'],)*3).fetchall() if u['verified'] else []
 selfie=db().execute('SELECT status FROM selfies WHERE uid=?',(u['id'],)).fetchone()
 profile_photo=db().execute('SELECT 1 FROM profile_photos WHERE uid=?',(u['id'],)).fetchone()
 return render_template('page.html',page='home',people=people,selfie=selfie,profile_photo=bool(profile_photo))
@app.route('/login',methods=['GET','POST'])
def login():
 error=''
 if request.method=='POST':
  email=request.form.get('email','').strip().lower(); pw=request.form.get('password',''); mode=request.form.get('mode')
  if mode=='register':
   name=request.form.get('name','').strip(); gender=request.form.get('gender','')
   if not name or len(name)>60 or '@' not in email or len(email)>254 or len(pw)<8 or gender not in ('Male','Female','Other') or not request.form.get('adult'): error='सभी जानकारी सही भरें, पासवर्ड कम से कम 8 अक्षर का हो और उम्र 18+ हो।'
   else:
    try:
     cur=db().execute('INSERT INTO users(name,email,pw,gender) VALUES(?,?,?,?)',(name,email,generate_password_hash(pw),gender)); db().commit(); session.clear(); session['uid']=cur.lastrowid; return redirect('/')
    except sqlite3.IntegrityError: error='यह ईमेल पहले से रजिस्टर्ड है।'
  else:
   u=db().execute('SELECT * FROM users WHERE email=? AND banned=0',(email,)).fetchone()
   if u and check_password_hash(u['pw'],pw): session.clear(); session['uid']=u['id']; return redirect('/')
   error='ईमेल या पासवर्ड गलत है।'
 return render_template('page.html',page='login',error=error)
@app.post('/logout')
def logout(): session.clear(); return redirect('/login')
def partner(uid):
 u=me(); p=db().execute('SELECT * FROM users WHERE id=? AND verified=1 AND banned=0 AND admin=0',(uid,)).fetchone()
 if not u or not u['verified'] or not p or u['id']==uid or db().execute('SELECT 1 FROM blocks WHERE (uid=? AND other=?) OR (uid=? AND other=?)',(u['id'],uid,uid,u['id'])).fetchone(): abort(403)
 return u,p
def contact_sharing(text):
 # Best-effort moderation of phone numbers and common contact links.
 text=unicodedata.normalize('NFKC',text).casefold()
 text=''.join(str(unicodedata.decimal(c)) if c.isdecimal() else c for c in text if unicodedata.category(c)!='Cf')
 if re.search(r'(?:\d[\s().+\-_/]*){7,}',text): return True
 if re.search(r'whats\s*app|wa\.me|chat\.whatsapp|api\.whatsapp|t\.me/|telegram|instagram\.com|facebook\.com|messenger\.com|[\w.+-]+@[\w.-]+\.[a-z]{2,}',text): return True
 return False
@app.route('/chat/<int:uid>',methods=['GET','POST'])
def chat(uid):
 u,p=partner(uid)
 if request.method=='POST':
  body=request.form.get('body','').strip()
  if contact_sharing(body):
   msgs=db().execute('SELECT * FROM messages WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?) ORDER BY id DESC LIMIT 100',(u['id'],uid,uid,u['id'])).fetchall()[::-1]
   return render_template('page.html',page='chat',p=p,msgs=msgs,warning='मोबाइल नंबर या संपर्क लिंक शेयर करना मना है। मैसेज बदलें।'),400
  if body and len(body)<=2000:
   db().execute('INSERT INTO messages(sender,receiver,body) VALUES(?,?,?)',(u['id'],uid,body)); db().commit()
  return redirect('/chat/'+str(uid))
 msgs=db().execute('SELECT * FROM messages WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?) ORDER BY id DESC LIMIT 100',(u['id'],uid,uid,u['id'])).fetchall()[::-1]
 return render_template('page.html',page='chat',p=p,msgs=msgs)
@app.post('/block/<int:uid>')
def block(uid):
 u,p=partner(uid); db().execute('INSERT OR IGNORE INTO blocks VALUES(?,?)',(u['id'],uid)); db().commit(); return redirect('/')
@app.post('/report/<int:uid>')
def report(uid):
 u,p=partner(uid); reason=request.form.get('reason','').strip()[:500]
 if reason: db().execute('INSERT INTO reports(uid,other,reason) VALUES(?,?,?)',(u['id'],uid,reason)); db().commit()
 return redirect('/')
@app.route('/admin',methods=['GET','POST'])
def admin():
 u=me()
 if not u or not u['admin']: abort(403)
 if request.method=='POST':
  uid=request.form.get('uid',type=int); action=request.form.get('action')
  if action in ('report_ban','report_dismiss'):
   rid=request.form.get('rid',type=int)
   r=db().execute("SELECT other FROM reports WHERE id=? AND status='pending'",(rid,)).fetchone()
   if not r: abort(400)
   if action=='report_ban':
    db().execute('UPDATE users SET banned=1 WHERE id=? AND admin=0',(r['other'],))
   db().execute('UPDATE reports SET status=?, reviewed=CURRENT_TIMESTAMP WHERE id=?',('banned' if action=='report_ban' else 'dismissed',rid))
  elif action=='verify':
   pending=db().execute("SELECT 1 FROM selfies WHERE uid=? AND status='pending' AND image IS NOT NULL",(uid,)).fetchone()
   if not pending: abort(400)
   db().execute('UPDATE users SET verified=1 WHERE id=? AND admin=0 AND banned=0 AND id IN (SELECT uid FROM profile_photos)',(uid,))
   db().execute("UPDATE selfies SET status='approved',image=NULL WHERE uid=?",(uid,))
  elif action=='reject':
   db().execute("UPDATE selfies SET status='rejected',image=NULL WHERE uid=?",(uid,))
   db().execute('UPDATE users SET verified=0 WHERE id=? AND admin=0',(uid,))
  elif action=='adult_verify': db().execute('UPDATE users SET adult_verified=1 WHERE id=? AND admin=0 AND verified=1 AND banned=0',(uid,))
  elif action=='adult_revoke': db().execute('UPDATE users SET adult_verified=0 WHERE id=? AND admin=0',(uid,))
  elif action=='ban': db().execute('UPDATE users SET banned=1 WHERE id=? AND admin=0',(uid,))
  elif action=='unverify': db().execute('UPDATE users SET verified=0 WHERE id=? AND admin=0',(uid,))
  db().commit(); return redirect('/admin')
 return render_template('page.html',page='admin',users=db().execute('SELECT users.*, s.status AS selfie_status, CASE WHEN p.uid IS NULL THEN 0 ELSE 1 END AS has_profile_photo FROM users LEFT JOIN selfies AS s ON users.id=s.uid LEFT JOIN profile_photos AS p ON users.id=p.uid WHERE admin=0').fetchall(),reports=db().execute("SELECT r.*, u.name AS reporter_name, p.name AS target_name FROM reports r LEFT JOIN users u ON u.id=r.uid LEFT JOIN users p ON p.id=r.other ORDER BY CASE WHEN r.status='pending' THEN 0 ELSE 1 END, r.id DESC").fetchall())
@app.post('/profile-photo')
def profile_photo_upload():
 u=me()
 if not u or u['admin'] or u['verified']: abort(403)
 f=request.files.get('profile_photo')
 if not f: abort(400)
 raw=f.read(5*1024*1024+1)
 if not raw or len(raw)>5*1024*1024: abort(400)
 try:
  im=Image.open(BytesIO(raw))
  if im.format not in ('JPEG','PNG') or im.width*im.height>16000000: abort(400)
  im.load(); im.thumbnail((1200,1200)); im=im.convert('RGB')
  out=BytesIO(); im.save(out,format='JPEG',quality=85)
 except (UnidentifiedImageError,OSError,ValueError,Image.DecompressionBombError): abort(400)
 db().execute("INSERT INTO profile_photos(uid,image) VALUES(?,?) ON CONFLICT(uid) DO UPDATE SET image=excluded.image,updated=CURRENT_TIMESTAMP",(u['id'],out.getvalue()))
 db().execute("UPDATE users SET verified=0 WHERE id=? AND admin=0",(u['id'],))
 db().execute("UPDATE selfies SET status='rejected',image=NULL WHERE uid=? AND status='approved'",(u['id'],))
 db().commit()
 return redirect('/')

@app.get('/profile-photo/<int:uid>')
def view_profile_photo(uid):
 r=db().execute('SELECT image FROM profile_photos WHERE uid=?',(uid,)).fetchone()
 if not r or not r['image']: abort(404)
 viewer=me()
 owner=db().execute('SELECT verified,banned FROM users WHERE id=? AND admin=0',(uid,)).fetchone()
 if not owner or owner['banned'] or (not owner['verified'] and (not viewer or not viewer['admin'])): abort(403)
 return Response(r['image'],mimetype='image/jpeg',headers={'Cache-Control':'no-store'})

@app.get('/admin/profile-photo/<int:uid>')
def admin_profile_photo(uid):
 u=me()
 if not u or not u['admin']: abort(403)
 r=db().execute('SELECT image FROM profile_photos WHERE uid=?',(uid,)).fetchone()
 if not r or not r['image']: abort(404)
 return Response(r['image'],mimetype='image/jpeg',headers={'Cache-Control':'no-store'})

@app.post('/selfie')
def selfie_upload():
 u=me()
 if not u or u['admin'] or u['verified']: abort(403)
 if not db().execute('SELECT 1 FROM profile_photos WHERE uid=?',(u['id'],)).fetchone(): abort(400,description='पहले प्रोफाइल फोटो अपलोड करें।')
 if not request.form.get('consent'): abort(400)
 f=request.files.get('selfie')
 if not f: abort(400)
 raw=f.read(5*1024*1024+1)
 if not raw or len(raw)>5*1024*1024: abort(400)
 try:
  im=Image.open(BytesIO(raw))
  if im.format not in ('JPEG','PNG') or im.width*im.height>16000000: abort(400)
  im.load(); im.thumbnail((1200,1200)); im=im.convert('RGB')
  out=BytesIO(); im.save(out,format='JPEG',quality=85)
 except (UnidentifiedImageError,OSError,ValueError,Image.DecompressionBombError): abort(400)
 db().execute("INSERT INTO selfies(uid,image,status) VALUES(?,?,'pending') ON CONFLICT(uid) DO UPDATE SET image=excluded.image,status='pending',submitted=CURRENT_TIMESTAMP",(u['id'],out.getvalue()))
 db().commit(); return redirect('/')
@app.get('/admin/selfie/<int:uid>')
def view_selfie(uid):
 u=me()
 if not u or not u['admin']: abort(403)
 r=db().execute("SELECT image FROM selfies WHERE uid=? AND status='pending'",(uid,)).fetchone()
 if not r or not r['image']: abort(404)
 return Response(r['image'],mimetype='image/jpeg',headers={'Cache-Control':'no-store'})

# Video calls: server-authoritative timing, mutual acceptance and paid extension.
import time, json, urllib.request, urllib.error, base64, hmac, hashlib
with app.app_context():
 db().executescript('''CREATE TABLE IF NOT EXISTS calls(id TEXT PRIMARY KEY, caller INTEGER NOT NULL, callee INTEGER NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, started REAL, paid_at REAL, order_id TEXT UNIQUE, payment_id TEXT UNIQUE);
 CREATE TABLE IF NOT EXISTS signals(id INTEGER PRIMARY KEY, call_id TEXT NOT NULL, sender INTEGER NOT NULL, payload TEXT NOT NULL);'''); db().commit()
with app.app_context():
 if 'adult_verified' not in {r['name'] for r in db().execute('PRAGMA table_info(users)')}:
  db().execute('ALTER TABLE users ADD COLUMN adult_verified INTEGER NOT NULL DEFAULT 0'); db().commit()

def call_for(cid):
 u=me()
 if not u: abort(403)
 c=db().execute('SELECT * FROM calls WHERE id=?',(cid,)).fetchone()
 if not c or u['id'] not in (c['caller'],c['callee']): abort(404)
 _,p=partner(c['callee'] if u['id']==c['caller'] else c['caller'])
 if not u['adult_verified'] or not p['adult_verified']: abort(403)
 return u,c
def deadline(c):
 if c['paid_at']: return c['paid_at']+300
 if c['started']: return c['started']+60
 return None
def call_state(c):
 now=time.time(); end=deadline(c)
 if c['status']=='ended': return 'ended'
 if not c['started'] and now>c['created']+120: return 'ended'
 if end and now>=end: return 'payment' if not c['paid_at'] else 'ended'
 return c['status']
@app.post('/call/invite/<int:uid>')
def invite_call(uid):
 u,p=partner(uid)
 if not u['adult_verified'] or not p['adult_verified']: abort(403)
 cid=secrets.token_urlsafe(24)
 db().execute("INSERT INTO calls(id,caller,callee,status,created) VALUES(?,?,?,'invited',?)",(cid,u['id'],uid,time.time())); db().commit()
 return redirect('/call/'+cid)
@app.get('/call/<cid>')
def call_page(cid):
 u,c=call_for(cid)
 return render_template('call.html',cid=cid,caller=c['caller']==u['id'],other=c['callee'] if c['caller']==u['id'] else c['caller'])
@app.get('/incoming')
def incoming():
 u=me()
 if not u or not u['verified'] or not u['adult_verified']: abort(403)
 rows=db().execute("SELECT c.id,u.name FROM calls c JOIN users u ON u.id=c.caller WHERE c.callee=? AND c.status='invited' AND c.created>? AND u.banned=0 AND u.verified=1",(u['id'],time.time()-120)).fetchall()
 return {'calls':[dict(r) for r in rows]}
@app.post('/call/<cid>/action')
def call_action(cid):
 u,c=call_for(cid); action=request.form.get('action'); state=call_state(c)
 if action=='end':
  settle_earning(c)
  db().execute("UPDATE calls SET status='ended' WHERE id=?",(cid,))
 elif action=='accept' and u['id']==c['callee'] and state=='invited':
  db().execute("UPDATE calls SET status='accepted' WHERE id=? AND status='invited'",(cid,))
 elif action=='start' and u['id']==c['caller'] and state=='accepted':
  db().execute('UPDATE calls SET started=? WHERE id=? AND started IS NULL',(time.time(),cid))
 else: abort(400)
 db().commit(); return {'ok':True}
@app.get('/call/<cid>/state')
def call_status(cid):
 u,c=call_for(cid); settle_earning(c); state=call_state(c)
 after=request.args.get('after',0,type=int)
 sig=db().execute('SELECT id,payload FROM signals WHERE call_id=? AND sender<>? AND id>? ORDER BY id LIMIT 100',(cid,u['id'],after)).fetchall() if state=='accepted' else []
 ice=[{'urls':'stun:stun.l.google.com:19302'}]
 if os.environ.get('TURN_URL'):
  ice.append({'urls':os.environ['TURN_URL'],'username':os.environ.get('TURN_USERNAME',''),'credential':os.environ.get('TURN_PASSWORD','')})
 return {'state':state,'remaining':max(0,int((deadline(c) or time.time())-time.time()+0.999)), 'paid':bool(c['paid_at']), 'started':bool(c['started']), 'signals':[{'id':r['id'],'payload':json.loads(r['payload'])} for r in sig], 'ice':ice}
@app.post('/call/<cid>/signal')
def signal(cid):
 u,c=call_for(cid)
 if call_state(c)!='accepted': abort(403)
 payload=request.form.get('payload','')
 if len(payload)>50000: abort(400)
 try:
  obj=json.loads(payload)
  if obj.get('type') not in ('offer','answer','ice','ready'): abort(400)
 except (ValueError,AttributeError): abort(400)
 db().execute('INSERT INTO signals(call_id,sender,payload) VALUES(?,?,?)',(cid,u['id'],payload)); db().commit(); return {'ok':True}

def razor(path, data=None):
 key=os.environ.get('RAZORPAY_KEY_ID','rzp_test_UFmc4Mld6zBUXz'); secret=os.environ.get('RAZORPAY_KEY_SECRET')
 if not key or not secret: abort(503,description='Payment gateway not configured')
 auth=base64.b64encode((key+':'+secret).encode()).decode()
 req=urllib.request.Request('https://api.razorpay.com/v1/'+path,data=json.dumps(data).encode() if data is not None else None,headers={'Authorization':'Basic '+auth,'Content-Type':'application/json'})
 try:
  with urllib.request.urlopen(req,timeout=15) as r: return json.load(r)
 except (urllib.error.URLError,ValueError): abort(502,description='Payment gateway unavailable')
# Wallet: INR 50 buys 250 units; a 5-minute call costs 50 units.
with app.app_context():
 db().executescript("""CREATE TABLE IF NOT EXISTS wallet_orders(id TEXT PRIMARY KEY, uid INTEGER NOT NULL, payment_id TEXT UNIQUE, credited INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS token_ledger(id INTEGER PRIMARY KEY, uid INTEGER NOT NULL, delta INTEGER NOT NULL, reference TEXT UNIQUE NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);""")
 db().commit()
def balance(uid):
 return db().execute('SELECT COALESCE(SUM(delta),0) FROM token_ledger WHERE uid=?',(uid,)).fetchone()[0]
@app.get('/wallet')
def wallet():
 u=me()
 if not u or u['admin']: abort(403)
 return render_template('wallet.html',balance=balance(u['id']))
@app.post('/wallet/order')
def wallet_order():
 u=me()
 if not u or u['admin'] or not u['verified'] or not u['adult_verified']: abort(403)
 result=razor('orders',{'amount':5000,'currency':'INR','receipt':secrets.token_hex(12)})
 oid=result['id']; db().execute('INSERT INTO wallet_orders(id,uid) VALUES(?,?)',(oid,u['id'])); db().commit()
 return {'order_id':oid,'key':os.environ.get('RAZORPAY_KEY_ID','rzp_test_UFmc4Mld6zBUXz'),'amount':5000,'currency':'INR'}
@app.post('/wallet/confirm')
def wallet_confirm():
 u=me()
 if not u or u['admin']: abort(403)
 oid=request.form.get('order_id',''); pid=request.form.get('payment_id',''); sig=request.form.get('signature',''); secret=os.environ.get('RAZORPAY_KEY_SECRET','')
 order=db().execute('SELECT * FROM wallet_orders WHERE id=? AND uid=?',(oid,u['id'])).fetchone()
 if not order or not secret or not re.fullmatch(r'pay_[A-Za-z0-9]+',pid): abort(400)
 expected=hmac.new(secret.encode(),(oid+'|'+pid).encode(),hashlib.sha256).hexdigest()
 if not hmac.compare_digest(expected,sig): abort(400)
 payment=razor('payments/'+pid)
 if payment.get('order_id')!=oid or payment.get('amount')!=5000 or payment.get('currency')!='INR' or payment.get('status')!='captured':
  return {'error':'Payment not captured; retry confirmation.'},409
 d=db()
 try:
  changed=d.execute('UPDATE wallet_orders SET credited=1,payment_id=? WHERE id=? AND uid=? AND credited=0',(pid,oid,u['id'])).rowcount
  if changed: d.execute('INSERT INTO token_ledger(uid,delta,reference) VALUES(?,250,?)',(u['id'],'payment:'+pid))
  d.commit()
 except sqlite3.IntegrityError:
  d.rollback(); abort(409)
 return {'ok':True,'balance':balance(u['id'])}
@app.post('/call/<cid>/spend')
def spend(cid):
 u,c=call_for(cid)
 if u['id']!=c['caller']: abort(403)
 d=db(); d.execute('BEGIN IMMEDIATE')
 c=d.execute('SELECT * FROM calls WHERE id=?',(cid,)).fetchone()
 if c['paid_at'] and c['status']=='accepted':
  d.commit(); return {'ok':True,'balance':balance(u['id'])}
 if call_state(c)!='payment' or time.time()>c['started']+180:
  d.rollback(); abort(403)
 if balance(u['id'])<50:
  d.rollback(); return {'error':'No tokens'},409
 d.execute('INSERT INTO token_ledger(uid,delta,reference) VALUES(?,-50,?)',(u['id'],'call:'+cid))
 d.execute('UPDATE calls SET paid_at=? WHERE id=?',(time.time(),cid)); d.commit()
 return {'ok':True,'balance':balance(u['id'])}


# Earnings are separate from purchased call tokens. Amounts are integer units.
with app.app_context():
 db().executescript("""CREATE TABLE IF NOT EXISTS earning_ledger(id INTEGER PRIMARY KEY, uid INTEGER NOT NULL, delta INTEGER NOT NULL, reference TEXT UNIQUE NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS withdrawals(id INTEGER PRIMARY KEY, uid INTEGER NOT NULL, tokens INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created TEXT DEFAULT CURRENT_TIMESTAMP);"""); db().commit()
def settle_earning(c):
 # Only the completed paid time window qualifies. A unique reference prevents duplicate credits.
 if c['paid_at'] and c['status']=='accepted' and time.time() >= c['paid_at']+300:
  db().execute('INSERT OR IGNORE INTO earning_ledger(uid,delta,reference) VALUES(?,250,?)',(c['callee'],'call:'+c['id'])); db().commit()
def settle_user(uid):
 rows=db().execute("SELECT * FROM calls WHERE callee=? AND paid_at IS NOT NULL AND status='accepted' AND paid_at+300<=?",(uid,time.time())).fetchall()
 for c in rows: settle_earning(c)
def earnings(uid):
 return db().execute('SELECT COALESCE(SUM(delta),0) FROM earning_ledger WHERE uid=?',(uid,)).fetchone()[0]
@app.get('/earnings')
def earning_page():
 u=me()
 if not u or u['admin']: abort(403)
 settle_user(u['id'])
 rows=db().execute('SELECT * FROM withdrawals WHERE uid=? ORDER BY id DESC',(u['id'],)).fetchall()
 return render_template('earnings.html',balance=earnings(u['id']),rows=rows)
@app.post('/earnings/withdraw')
def withdraw():
 u=me()
 if not u or u['admin'] or not u['verified'] or not u['adult_verified']: abort(403)
 upi=request.form.get('upi_id','').strip()
 if not re.fullmatch(r'[A-Za-z0-9._-]{2,256}@[A-Za-z][A-Za-z0-9.-]{1,63}',upi): abort(400,description='Valid UPI ID required')
 n=request.form.get('tokens',type=int)
 if not n or n<50 or n%50 or n>1000000: abort(400)
 settle_user(u['id']); d=db(); d.execute('BEGIN IMMEDIATE')
 if earnings(u['id'])<n: d.rollback(); abort(400)
 cur=d.execute('INSERT INTO withdrawals(uid,tokens,upi_id) VALUES(?,?,?)',(u['id'],n,upi))
 d.execute('INSERT INTO earning_ledger(uid,delta,reference) VALUES(?,?,?)',(u['id'],-n,'withdraw:'+str(cur.lastrowid))); d.commit(); return redirect('/earnings')
@app.route('/admin/withdrawals',methods=['GET','POST'])
def admin_withdrawals():
 u=me()
 if not u or not u['admin']: abort(403)
 if request.method=='POST':
  wid=request.form.get('wid',type=int); action=request.form.get('action')
  if action not in ('paid','reject'): abort(400)
  d=db(); d.execute('BEGIN IMMEDIATE')
  r=d.execute("SELECT * FROM withdrawals WHERE id=? AND status='pending'",(wid,)).fetchone()
  if not r: d.rollback(); abort(400)
  if action=='reject': d.execute('INSERT INTO earning_ledger(uid,delta,reference) VALUES(?,?,?)',(r['uid'],r['tokens'],'refund:'+str(wid)))
  d.execute('UPDATE withdrawals SET status=? WHERE id=?',('paid' if action=='paid' else 'rejected',wid)); d.commit(); return redirect('/admin/withdrawals')
 rows=db().execute('SELECT w.*,u.name FROM withdrawals w JOIN users u ON u.id=w.uid ORDER BY w.id DESC').fetchall()
 return render_template('withdrawals.html',rows=rows)

# UPI payout details are attached to each withdrawal request (manual payout).
with app.app_context():
 cols={r['name'] for r in db().execute('PRAGMA table_info(withdrawals)')}
 if 'upi_id' not in cols: db().execute("ALTER TABLE withdrawals ADD COLUMN upi_id TEXT NOT NULL DEFAULT ''")
 db().commit()

if __name__=='__main__': app.run(host='0.0.0.0',port=int(os.environ.get('PORT',5000)))
