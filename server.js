require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { Pool } = require("pg");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
if (!process.env.DATABASE_URL) console.warn("DATABASE_URL is not configured");
if (!process.env.JWT_SECRET) console.warn("JWT_SECRET is not configured");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !/localhost|127\\.0\\.0\\.1/.test(process.env.DATABASE_URL)
    ? { rejectUnauthorized: false } : false,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const clean = v => String(v ?? "").trim();
const emailNorm = v => clean(v).toLowerCase();
const validEmail = v => /^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(v);
const positiveInt = v => Number.isSafeInteger(Number(v)) && Number(v) > 0;
const tokenFor = user => jwt.sign({ id:user.id, role:user.role }, process.env.JWT_SECRET, { expiresIn:"14d" });

async function migrate() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer',
      points BIGINT NOT NULL DEFAULT 0, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS products (
      id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '',
      category TEXT DEFAULT 'عام', price NUMERIC(12,2) NOT NULL DEFAULT 0,
      currency TEXT NOT NULL DEFAULT 'DZD', image_url TEXT DEFAULT '',
      stock INTEGER NOT NULL DEFAULT 0, active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id),
      customer_name TEXT NOT NULL, phone TEXT NOT NULL, address TEXT NOT NULL,
      country TEXT DEFAULT 'DZ', payment_method TEXT DEFAULT 'cod',
      payment_status TEXT DEFAULT 'unpaid', order_status TEXT DEFAULT 'new',
      total NUMERIC(12,2) NOT NULL DEFAULT 0, currency TEXT DEFAULT 'DZD',
      items JSONB NOT NULL DEFAULT '[]'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS adgem_conversions (
      id BIGSERIAL PRIMARY KEY, conversion_id TEXT UNIQUE NOT NULL,
      user_id BIGINT REFERENCES users(id), amount BIGINT NOT NULL DEFAULT 0,
      payout NUMERIC(12,4) DEFAULT 0, offer_name TEXT DEFAULT '',
      payload JSONB DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE users ADD COLUMN IF NOT EXISTS phone TEXT DEFAULT '';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS whatsapp TEXT DEFAULT '';
    ALTER TABLE products ADD COLUMN IF NOT EXISTS seller_id BIGINT REFERENCES users(id);
    ALTER TABLE products ADD COLUMN IF NOT EXISTS approval_status TEXT NOT NULL DEFAULT 'approved';
    ALTER TABLE products ADD COLUMN IF NOT EXISTS seller_phone TEXT DEFAULT '';
    ALTER TABLE products ADD COLUMN IF NOT EXISTS seller_whatsapp TEXT DEFAULT '';
    ALTER TABLE products ADD COLUMN IF NOT EXISTS rejection_reason TEXT DEFAULT '';
    ALTER TABLE products ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;
    CREATE TABLE IF NOT EXISTS order_item_records (
      id BIGSERIAL PRIMARY KEY, order_id BIGINT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
      product_id BIGINT, seller_id BIGINT REFERENCES users(id),
      product_name TEXT NOT NULL, quantity INTEGER NOT NULL, unit_price NUMERIC(12,2) NOT NULL,
      currency TEXT NOT NULL DEFAULT 'DZD', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_products_public ON products(active, approval_status);
    CREATE INDEX IF NOT EXISTS idx_products_seller ON products(seller_id);
    CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id);
    CREATE INDEX IF NOT EXISTS idx_order_items_seller ON order_item_records(seller_id);
  `);

  if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
    const email = emailNorm(process.env.ADMIN_EMAIL);
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
    const existing = await pool.query("SELECT id FROM users WHERE email=$1", [email]);
    if (existing.rowCount) {
      await pool.query("UPDATE users SET role='admin' WHERE email=$1", [email]);
    } else {
      await pool.query("INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,'admin')",
        ["BOR SHOP Admin", email, hash]);
    }
  }

  const count = await pool.query("SELECT COUNT(*)::int AS n FROM products");
  if (count.rows[0].n === 0) {
    await pool.query(`INSERT INTO products(name,description,category,price,currency,image_url,stock,active,approval_status)
      VALUES
      ('سماعات لاسلكية','صوت واضح وتصميم مريح','إلكترونيات',3500,'DZD','https://images.unsplash.com/photo-1505740420928-5e560c06d30e?w=900',12,true,'approved'),
      ('ساعة عصرية','ساعة أنيقة للاستعمال اليومي','إكسسوارات',4200,'DZD','https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=900',8,true,'approved'),
      ('حقيبة يومية','حقيبة عملية وخفيفة','أزياء',2800,'DZD','https://images.unsplash.com/photo-1548036328-c9fa89d128fa?w=900',10,true,'approved'),
      ('مصباح مكتبي','إضاءة مناسبة للمكتب','منزل',1900,'DZD','https://images.unsplash.com/photo-1507470575967-9b6ca3f7a2d3?w=900' ,5,true,'approved')`);
  }
}

function auth(req,res,next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return res.status(401).json({ error:"يرجى تسجيل الدخول أولاً" });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = { id: Number(payload.id), role: payload.role };
    next();
  } catch { return res.status(401).json({ error:"انتهت الجلسة، سجل الدخول مجدداً" }); }
}
const adminOnly = (req,res,next) => req.user?.role === "admin"
  ? next() : res.status(403).json({ error:"هذه الصفحة للمدير فقط" });
const sellerOnly = (req,res,next) => ["seller","admin"].includes(req.user?.role)
  ? next() : res.status(403).json({ error:"هذه الخدمة متاحة لحسابات البائعين" });

app.get("/api/health", (req,res) => res.json({ ok:true, service:"BOR SHOP", time:new Date().toISOString() }));

app.post("/api/auth/register", asyncRoute(async (req,res) => {
  const name=clean(req.body.name), email=emailNorm(req.body.email), password=String(req.body.password||"");
  const role=req.body.accountType === "seller" ? "seller" : "customer";
  if (name.length<2 || !validEmail(email) || password.length<8)
    return res.status(400).json({error:"أدخل اسماً وبريداً صحيحاً وكلمة مرور من 8 أحرف على الأقل"});
  const hash=await bcrypt.hash(password,12);
  try {
    const r=await pool.query(`INSERT INTO users(name,email,password_hash,role,phone,whatsapp)
      VALUES($1,$2,$3,$4,$5,$6) RETURNING id,name,email,role,points`,[name,email,hash,role,clean(req.body.phone),clean(req.body.whatsapp)]);
    const user=r.rows[0];
    res.status(201).json({token:tokenFor(user),user});
  } catch(e) {
    if(e.code==="23505") return res.status(409).json({error:"هذا البريد مسجل من قبل"});
    throw e;
  }
}));

app.post("/api/auth/login", asyncRoute(async (req,res) => {
  const email=emailNorm(req.body.email), password=String(req.body.password||"");
  const r=await pool.query("SELECT id,name,email,password_hash,role,points FROM users WHERE email=$1",[email]);
  if(!r.rowCount || !(await bcrypt.compare(password,r.rows[0].password_hash)))
    return res.status(401).json({error:"البريد الإلكتروني أو كلمة المرور غير صحيحة"});
  const u=r.rows[0], user={id:u.id,name:u.name,email:u.email,role:u.role,points:u.points};
  res.json({token:tokenFor(user),user});
}));

app.get("/api/me",auth,asyncRoute(async(req,res)=>{
  const r=await pool.query("SELECT id,name,email,role,points,phone,whatsapp FROM users WHERE id=$1",[req.user.id]);
  if(!r.rowCount) return res.status(404).json({error:"الحساب غير موجود"});
  res.json({user:r.rows[0]});
}));

app.get("/api/products",asyncRoute(async(req,res)=>{
  const r=await pool.query(`SELECT p.id,p.name,p.description,p.category,p.price,p.currency,p.image_url,p.stock,
    p.seller_phone,p.seller_whatsapp,p.seller_id
    FROM products p WHERE p.active=TRUE AND p.approval_status='approved' AND p.stock>=0
    ORDER BY p.created_at DESC`);
  res.json({products:r.rows});
}));
app.get("/api/categories",asyncRoute(async(req,res)=>{
  const r=await pool.query("SELECT DISTINCT category FROM products WHERE active=TRUE AND approval_status='approved' ORDER BY category");
  res.json({categories:["الكل",...r.rows.map(x=>x.category).filter(Boolean)]});
}));

app.post("/api/orders",auth,asyncRoute(async(req,res)=>{
  const items=Array.isArray(req.body.items)?req.body.items:[];
  const customerName=clean(req.body.customerName),phone=clean(req.body.phone),address=clean(req.body.address);
  const country=clean(req.body.country)||"DZ", payment=clean(req.body.paymentMethod)||"cod";
  if(!items.length || items.length>30 || !customerName || !phone || !address)
    return res.status(400).json({error:"أكمل بيانات الطلب والمنتجات"});
  if(payment!=="cod") return res.status(400).json({error:"الدفع الإلكتروني غير مفعّل حالياً؛ اختر الدفع عند الاستلام"});
  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    let total=0,currency=null; const safeItems=[];
    for(const item of items){
      const id=Number(item.productId), qty=Number(item.quantity);
      if(!positiveInt(id)||!Number.isInteger(qty)||qty<1||qty>20) throw new Error("بيانات المنتج أو الكمية غير صحيحة");
      const pr=await client.query("SELECT id,name,price,currency,stock,seller_id FROM products WHERE id=$1 AND active=TRUE AND approval_status='approved' FOR UPDATE",[id]);
      if(!pr.rowCount) throw new Error("أحد المنتجات لم يعد متاحاً");
      const p=pr.rows[0]; if(p.stock<qty) throw new Error("الكمية المطلوبة غير متوفرة: "+p.name);
      if(currency && currency!==p.currency) throw new Error("يرجى إنشاء طلب منفصل للمنتجات ذات العملات المختلفة");
      currency=p.currency; const line=Number(p.price)*qty; total+=line;
      await client.query("UPDATE products SET stock=stock-$1 WHERE id=$2",[qty,id]);
      safeItems.push({productId:p.id,name:p.name,price:Number(p.price),currency:p.currency,quantity:qty,sellerId:p.seller_id});
    }
    const o=await client.query(`INSERT INTO orders(user_id,customer_name,phone,address,country,payment_method,total,currency,items)
      VALUES($1,$2,$3,$4,$5,'cod',$6,$7,$8) RETURNING *`,
      [req.user.id,customerName,phone,address,country,total,currency||"DZD",JSON.stringify(safeItems)]);
    for(const it of safeItems) await client.query(`INSERT INTO order_item_records(order_id,product_id,seller_id,product_name,quantity,unit_price,currency)
      VALUES($1,$2,$3,$4,$5,$6,$7)`,[o.rows[0].id,it.productId,it.sellerId,it.name,it.quantity,it.price,it.currency]);
    await client.query("COMMIT");
    res.status(201).json({order:o.rows[0]});
  }catch(e){await client.query("ROLLBACK");res.status(400).json({error:e.message});}
  finally{client.release();}
}));
app.get("/api/orders/mine",auth,asyncRoute(async(req,res)=>{
  const r=await pool.query("SELECT id,total,currency,order_status,payment_status,created_at FROM orders WHERE user_id=$1 ORDER BY created_at DESC",[req.user.id]);
  res.json({orders:r.rows});
}));

app.get("/api/seller/products",auth,sellerOnly,asyncRoute(async(req,res)=>{
  const r=await pool.query("SELECT * FROM products WHERE seller_id=$1 ORDER BY created_at DESC",[req.user.id]);
  res.json({products:r.rows});
}));
app.post("/api/seller/products",auth,sellerOnly,asyncRoute(async(req,res)=>{
  const b=req.body, name=clean(b.name), price=Number(b.price), stock=Number(b.stock);
  if(name.length<2||!Number.isFinite(price)||price<=0||!Number.isInteger(stock)||stock<0)
    return res.status(400).json({error:"تحقق من اسم المنتج والسعر والمخزون"});
  const r=await pool.query(`INSERT INTO products(name,description,category,price,currency,image_url,stock,active,approval_status,seller_id,seller_phone,seller_whatsapp)
    VALUES($1,$2,$3,$4,$5,$6,$7,FALSE,'pending',$8,$9,$10) RETURNING *`,
    [name,clean(b.description),clean(b.category)||"عام",price,clean(b.currency)||"DZD",clean(b.image_url),stock,req.user.id,clean(b.seller_phone),clean(b.seller_whatsapp)]);
  res.status(201).json({product:r.rows[0],message:"تم إرسال المنتج للمراجعة ولن يظهر في المتجر قبل موافقة الإدارة"});
}));
app.get("/api/seller/orders",auth,sellerOnly,asyncRoute(async(req,res)=>{
  const r=await pool.query(`SELECT o.id,o.customer_name,o.phone,o.address,o.order_status,o.created_at,
    i.product_name,i.quantity,i.unit_price,i.currency
    FROM order_item_records i JOIN orders o ON o.id=i.order_id
    WHERE i.seller_id=$1 ORDER BY o.created_at DESC`,[req.user.id]);
  res.json({orders:r.rows});
}));

app.get("/api/admin/summary",auth,adminOnly,asyncRoute(async(req,res)=>{
  const [u,p,o,pend,points]=await Promise.all([
    pool.query("SELECT COUNT(*)::int n FROM users"),
    pool.query("SELECT COUNT(*)::int n FROM products WHERE active=TRUE AND approval_status='approved'"),
    pool.query("SELECT COUNT(*)::int n FROM orders"),
    pool.query("SELECT COUNT(*)::int n FROM products WHERE approval_status='pending'"),
    pool.query("SELECT COALESCE(SUM(points),0)::bigint n FROM users")
  ]);
  res.json({users:u.rows[0].n,products:p.rows[0].n,orders:o.rows[0].n,pendingProducts:pend.rows[0].n,totalPoints:points.rows[0].n});
}));
app.get("/api/admin/users",auth,adminOnly,asyncRoute(async(req,res)=>{
  const r=await pool.query("SELECT id,name,email,role,points,created_at FROM users ORDER BY created_at DESC LIMIT 300");
  res.json({users:r.rows});
}));
app.get("/api/admin/products",auth,adminOnly,asyncRoute(async(req,res)=>{
  const r=await pool.query(`SELECT p.*,u.name AS seller_name FROM products p LEFT JOIN users u ON u.id=p.seller_id
    ORDER BY CASE WHEN p.approval_status='pending' THEN 0 ELSE 1 END,p.created_at DESC LIMIT 500`);
  res.json({products:r.rows});
}));
app.post("/api/admin/products",auth,adminOnly,asyncRoute(async(req,res)=>{
  const b=req.body,name=clean(b.name),price=Number(b.price),stock=Number(b.stock);
  if(name.length<2||!Number.isFinite(price)||price<0||!Number.isInteger(stock)||stock<0)
    return res.status(400).json({error:"بيانات المنتج غير صحيحة"});
  const r=await pool.query(`INSERT INTO products(name,description,category,price,currency,image_url,stock,active,approval_status,approved_at)
    VALUES($1,$2,$3,$4,$5,$6,$7,TRUE,'approved',NOW()) RETURNING *`,
    [name,clean(b.description),clean(b.category)||"عام",price,clean(b.currency)||"DZD",clean(b.image_url),stock]);
  res.status(201).json({product:r.rows[0]});
}));
app.patch("/api/admin/products/:id/review",auth,adminOnly,asyncRoute(async(req,res)=>{
  const status=clean(req.body.status);
  if(!["approved","rejected"].includes(status)) return res.status(400).json({error:"حالة المراجعة غير صحيحة"});
  const r=await pool.query(`UPDATE products SET approval_status=$1,active=$2,rejection_reason=$3,approved_at=CASE WHEN $2 THEN NOW() ELSE NULL END
    WHERE id=$4 RETURNING *`,[status,status,clean(req.body.reason),req.params.id]);
  if(!r.rowCount) return res.status(404).json({error:"المنتج غير موجود"});
  res.json({product:r.rows[0]});
}));
app.get("/api/admin/orders",auth,adminOnly,asyncRoute(async(req,res)=>{
  const r=await pool.query("SELECT * FROM orders ORDER BY created_at DESC LIMIT 300");
  res.json({orders:r.rows});
}));
app.patch("/api/admin/orders/:id",auth,adminOnly,asyncRoute(async(req,res)=>{
  const allowed=["new","confirmed","shipped","delivered","cancelled"], status=clean(req.body.status);
  if(!allowed.includes(status)) return res.status(400).json({error:"حالة الطلب غير صحيحة"});
  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    const old=await client.query("SELECT * FROM orders WHERE id=$1 FOR UPDATE",[req.params.id]);
    if(!old.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"الطلب غير موجود"});}
    const o=old.rows[0];
    if(status==="cancelled" && o.order_status!=="cancelled"){
      const items=Array.isArray(o.items)?o.items:[];
      for(const it of items){
        if(positiveInt(it.productId)&&positiveInt(it.quantity))
          await client.query("UPDATE products SET stock=stock+$1 WHERE id=$2",[Number(it.quantity),Number(it.productId)]);
      }
    }
    const updated=await client.query("UPDATE orders SET order_status=$1 WHERE id=$2 RETURNING *",[status,req.params.id]);
    await client.query("COMMIT");res.json({order:updated.rows[0]});
  }catch(e){await client.query("ROLLBACK");throw e;}finally{client.release();}
}));

app.get("/api/adgem/wall",auth,asyncRoute(async(req,res)=>{
  const base=process.env.ADGEM_WALL_URL;
  if(!base) return res.status(503).json({error:"رابط عروض AdGem غير مضبوط في إعدادات الخادم"});
  const url=new URL(base);
  if(process.env.ADGEM_APP_ID) url.searchParams.set("appid",process.env.ADGEM_APP_ID);
  url.searchParams.set("playerid",String(req.user.id));
  res.json({url:url.toString()});
}));
app.post("/postbacks/adgem/v3",asyncRoute(async(req,res)=>{
  const body=req.body||{};
  const conversionId=clean(body.conversion_id||body.conversionid||body.transaction_id||body.id);
  const userId=Number(body.player_id||body.playerid||body.user_id);
  const amount=Number(body.amount||body.points||0);
  const payout=Number(body.payout||0);
  if(!conversionId||!positiveInt(userId)||!Number.isSafeInteger(amount)||amount<=0||!Number.isFinite(payout)||payout<0)
    return res.status(400).send("invalid");
  // Signature validation is deliberately not guessed. Enable only after matching AdGem's current documented signing method.
  if(process.env.ADGEM_VERIFY_SIGNATURE==="true"){
    const supplied=clean(req.headers["x-adgem-signature"]||body.signature);
    const expected=crypto.createHmac("sha256",process.env.ADGEM_POSTBACK_KEY||"").update(JSON.stringify(body)).digest("hex");
    const a=Buffer.from(supplied),b=Buffer.from(expected);
    if(!supplied||a.length!==b.length||!crypto.timingSafeEqual(a,b)) return res.status(401).send("signature");
  }
  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    const u=await client.query("SELECT id FROM users WHERE id=$1 FOR UPDATE",[userId]);
    if(!u.rowCount){await client.query("ROLLBACK");return res.status(404).send("user");}
    const ins=await client.query(`INSERT INTO adgem_conversions(conversion_id,user_id,amount,payout,offer_name,payload)
      VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(conversion_id) DO NOTHING RETURNING id`,
      [conversionId,userId,amount,payout,clean(body.offer_name||body.offer),JSON.stringify(body)]);
    if(ins.rowCount) await client.query("UPDATE users SET points=points+$1 WHERE id=$2",[amount,userId]);
    await client.query("COMMIT");res.status(200).send("ok");
  }catch(e){await client.query("ROLLBACK");throw e;}finally{client.release();}
}));

app.get("/admin",(req,res)=>res.sendFile(path.join(__dirname,"public","admin.html")));
app.get("/",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.use((err,req,res,next)=>{
  console.error(err);
  if(res.headersSent) return next(err);
  res.status(500).json({error:"حدث خطأ في الخادم. حاول لاحقاً"});
});
migrate().then(()=>app.listen(PORT,()=>console.log(`BOR SHOP listening on ${PORT}`)))
  .catch(err=>{console.error("Database initialization failed:",err);process.exit(1);});
