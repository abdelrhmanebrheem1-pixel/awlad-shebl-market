const enc = new TextEncoder();
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {
  status, headers: {'content-type':'application/json; charset=utf-8', 'cache-control':'no-store', ...headers}
});
const fail = (message, status=400) => json({error:message}, status);
const hex = b => [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const random = (n=32) => hex(crypto.getRandomValues(new Uint8Array(n)));
const now = () => Math.floor(Date.now()/1000);
const units = ['kg','piece','pack','carton','liter','g'];
const tables = {
  categories:['name','image_id','sort','active'],
  products:['name','description','price','sale_price','category_id','stock','sku','available','featured','bestseller','unit','images'],
  banners:['title','subtitle','description','button_text','button_link','image_id','mobile_image_id','active','sort'],
  discounts:['code','type','value','min_subtotal','max_uses','active']
};
const settingsAllowed = new Set(['whatsapp','shipping_fee','store_name','logo_image_id','address','phone','instagram','facebook','about_text']);
const toNum = v => Number(v);
const isInt = v => Number.isInteger(Number(v));
const clampText = (v,n=500) => String(v ?? '').trim().slice(0,n);
const validPhone = v => /^[0-9+()\-\s]{8,20}$/.test(String(v||''));
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(salt),iterations:100000}, key, 256));
}
async function readJSON(req) {
  try { return await req.json(); } catch { throw new Error('صيغة البيانات غير صحيحة'); }
}
function originAllowed(req) {
  const origin = req.headers.get('origin');
  return !origin || origin === new URL(req.url).origin;
}
async function getAdmin(req, env) {
  const cookie = req.headers.get('cookie') || '';
  const sid = cookie.match(/(?:^|;\s*)sid=([a-f0-9]{64})(?:;|$)/)?.[1];
  if (!sid) return null;
  return env.DB.prepare(`SELECT a.id AS admin_id,a.role,a.username
    FROM sessions s JOIN admins a ON a.id=s.admin_id
    WHERE s.sid=? AND s.exp>?`).bind(sid,now()).first();
}
function requireAdmin(session, superOnly=false) {
  if (!session) return fail('يجب تسجيل الدخول أولاً',401);
  if (superOnly && session.role !== 'admin') return fail('هذه العملية متاحة للمدير العام فقط',403);
  return null;
}
async function getSettings(DB) {
  const rows = (await DB.prepare('SELECT k,v FROM settings').all()).results;
  return Object.fromEntries(rows.map(x=>[x.k,x.v]));
}
async function rollbackBatch(DB, statements) {
  try { return await DB.batch(statements); }
  catch (e) { throw e; }
}
export default {
 async fetch(req, env) {
  const url = new URL(req.url), path=url.pathname, method=req.method, DB=env.DB;
  try {
   if (path.startsWith('/api/') && !originAllowed(req) && !['GET','HEAD','OPTIONS'].includes(method)) return fail('طلب غير موثوق',403);
   if (method==='OPTIONS') return new Response(null,{status:204,headers:{'allow':'GET,POST,PUT,PATCH,DELETE,OPTIONS'}});
   if (path==='/api/setup/status' && method==='GET') {
    const count=await DB.prepare('SELECT COUNT(*) AS n FROM admins').first();
    return json({setupRequired:Number(count.n)===0});
   }
   if (path==='/api/setup' && method==='POST') {
    const b=await readJSON(req);
    const username=clampText(b.username,40), password=String(b.password||'');
    if (!/^[\p{L}\p{N}_.-]{3,40}$/u.test(username) || password.length<12) return fail('اسم المستخدم يجب أن يكون 3 أحرف على الأقل وكلمة المرور 12 حرفاً على الأقل',400);
    const salt=random(16), hash=await passwordHash(password,salt);
    const result=await DB.prepare('INSERT INTO admins(username,salt,hash,role) SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM admins)').bind(username,salt,hash,'admin').run();
    if (Number(result.meta.changes)!==1) return fail('تم إنشاء المدير الأول بالفعل. سجّل الدخول.',403);
    return json({ok:true,message:'تم إنشاء المدير الأول'});
   }
   if (path==='/api/login' && method==='POST') {
    const b=await readJSON(req), username=clampText(b.username,40), password=String(b.password||'');
    const a=await DB.prepare('SELECT * FROM admins WHERE username=?').bind(username).first();
    if (!a || (await passwordHash(password,a.salt)).toLowerCase() !== String(a.hash).toLowerCase()) return fail('اسم المستخدم أو كلمة المرور غير صحيحة',401);
    const sid=random(32), exp=now()+8*60*60;
    await DB.prepare('INSERT INTO sessions(sid,admin_id,exp) VALUES(?,?,?)').bind(sid,a.id,exp).run();
    return json({ok:true,username:a.username,role:a.role},200,{'set-cookie':`sid=${sid}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`});
   }
   if (path==='/api/logout' && method==='POST') {
    const sid=(req.headers.get('cookie')||'').match(/(?:^|;\s*)sid=([a-f0-9]{64})(?:;|$)/)?.[1];
    if (sid) await DB.prepare('DELETE FROM sessions WHERE sid=?').bind(sid).run();
    return json({ok:true},200,{'set-cookie':'sid=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0'});
   }
   let match;
   if ((match=path.match(/^\/api\/img\/(\d+)$/)) && method==='GET') {
    const image=await DB.prepare('SELECT mime,data FROM images WHERE id=?').bind(match[1]).first();
    if (!image) return new Response('',{status:404});
    const raw=image.data;
    let bytes;
    if(raw instanceof ArrayBuffer) bytes=new Uint8Array(raw);
    else if(ArrayBuffer.isView(raw)) bytes=new Uint8Array(raw.buffer,raw.byteOffset,raw.byteLength);
    else if(Array.isArray(raw)) bytes=Uint8Array.from(raw);
    else if(raw && typeof raw==='object' && Number.isSafeInteger(raw.length)) bytes=Uint8Array.from(raw);
    else return json({error:'تعذر قراءة بيانات الصورة من قاعدة البيانات'},500);
    if(!bytes.byteLength) return new Response('',{status:404});
    const isPNG=bytes.length>=8&&bytes[0]===137&&bytes[1]===80&&bytes[2]===78&&bytes[3]===71&&bytes[4]===13&&bytes[5]===10&&bytes[6]===26&&bytes[7]===10;
    const isJPEG=bytes.length>=3&&bytes[0]===255&&bytes[1]===216&&bytes[2]===255;
    const isWEBP=bytes.length>=12&&bytes[0]===82&&bytes[1]===73&&bytes[2]===70&&bytes[3]===70&&bytes[8]===87&&bytes[9]===69&&bytes[10]===66&&bytes[11]===80;
    const mime=isPNG?'image/png':isJPEG?'image/jpeg':isWEBP?'image/webp':image.mime;
    if(!['image/png','image/jpeg','image/webp'].includes(mime)) return json({error:'صيغة الصورة غير مدعومة'},415);
    return new Response(bytes,{status:200,headers:{'content-type':mime,'content-length':String(bytes.byteLength),'x-content-type-options':'nosniff','cache-control':'no-store','access-control-allow-origin':'*'}});
   }
   if (path==='/api/settings' && method==='GET') return json(await getSettings(DB));
   if (path==='/api/categories' && method==='GET') return json((await DB.prepare('SELECT id,name,image_id,sort FROM categories WHERE active=1 ORDER BY sort,id').all()).results);
   if (path==='/api/banners' && method==='GET') return json((await DB.prepare('SELECT id,title,subtitle,description,button_text,button_link,image_id,mobile_image_id,sort FROM banners WHERE active=1 ORDER BY sort,id').all()).results);
   if (path==='/api/products' && method==='GET') {
    const q=url.searchParams, where=['1=1'], args=[];
    if(q.get('q')) { where.push('name LIKE ?'); args.push('%'+clampText(q.get('q'),80)+'%'); }
    if(q.get('cat') && /^\d+$/.test(q.get('cat'))) { where.push('category_id=?'); args.push(Number(q.get('cat'))); }
    for(const f of ['featured','bestseller']) if(q.get(f)==='1') where.push(`${f}=1`);
    if(q.get('offers')==='1') where.push('sale_price IS NOT NULL AND sale_price<price');
    where.push('available=1');
    const limit=Math.min(Math.max(Number(q.get('limit'))||24,1),60), page=Math.max(Number(q.get('page'))||1,1), offset=(page-1)*limit;
    const sort=q.get('sort');
    const order=sort==='price_asc'?'COALESCE(sale_price,price) ASC,id DESC':sort==='price_desc'?'COALESCE(sale_price,price) DESC,id DESC':q.get('new')==='1'?'created DESC,id DESC':'id DESC';
    const sql=`FROM products WHERE ${where.join(' AND ')}`;
    const [rows,count]=await Promise.all([
      DB.prepare(`SELECT id,name,description,price,sale_price,category_id,stock,sku,available,featured,bestseller,unit,images,created ${sql} ORDER BY ${order} LIMIT ? OFFSET ?`).bind(...args,limit,offset).all(),
      DB.prepare(`SELECT COUNT(*) AS total ${sql}`).bind(...args).first()
    ]);
    return json({items:rows.results,total:count.total,page,limit});
   }
   if ((match=path.match(/^\/api\/products\/(\d+)$/)) && method==='GET') {
    const p=await DB.prepare('SELECT id,name,description,price,sale_price,category_id,stock,unit,images,sku FROM products WHERE id=? AND available=1').bind(match[1]).first();
    return p?json(p):fail('المنتج غير موجود',404);
   }
   if (path==='/api/orders' && method==='POST') {
    const b=await readJSON(req);
    const name=clampText(b.name,100), phone=clampText(b.phone,20), address=clampText(b.address,500), notes=clampText(b.notes,500);
    if(!name || !validPhone(phone) || !address || !Array.isArray(b.items) || !b.items.length || b.items.length>80) return fail('يرجى استكمال بيانات العميل والطلب',400);
    const quantities=new Map();
    for(const item of b.items) {
      const id=Number(item.id), qty=Number(item.qty);
      if(!Number.isSafeInteger(id)||id<1||!Number.isFinite(qty)||qty<=0||qty>500) return fail('يوجد منتج أو كمية غير صحيحة',400);
      quantities.set(id,(quantities.get(id)||0)+qty);
    }
    if([...quantities.values()].some(q=>q>500)) return fail('الكمية المطلوبة أكبر من الحد المسموح',400);
    const ids=[...quantities.keys()], placeholders=ids.map(()=>'?').join(',');
    const products=(await DB.prepare(`SELECT id,name,price,sale_price,stock,unit,available FROM products WHERE id IN (${placeholders})`).bind(...ids).all()).results;
    if(products.length!==ids.length || products.some(p=>!p.available)) return fail('أحد المنتجات لم يعد متاحاً',409);
    const pmap=new Map(products.map(p=>[p.id,p]));
    const items=[]; let subtotal=0;
    for(const [id,qty] of quantities) {
      const p=pmap.get(id);
      if(!['kg','liter'].includes(p.unit) && !Number.isInteger(qty)) return fail(`الكمية في ${p.name} يجب أن تكون عدداً صحيحاً`,400);
      const unitPrice=Number(p.sale_price!==null?p.sale_price:p.price);
      const line=Math.round(unitPrice*qty*100)/100;
      subtotal+=line; items.push({id,name:p.name,qty,unit:p.unit,price:unitPrice,line});
    }
    subtotal=Math.round(subtotal*100)/100;
    const couponCode=clampText(b.coupon_code,40).toUpperCase();
    let coupon=null, discount=0;
    if(couponCode) {
      coupon=await DB.prepare('SELECT * FROM discounts WHERE code=? COLLATE NOCASE AND active=1').bind(couponCode).first();
      if(!coupon || subtotal<Number(coupon.min_subtotal) || (coupon.max_uses>0 && coupon.uses>=coupon.max_uses)) return fail('كود الخصم غير صالح أو لم تتحقق شروطه',400);
      discount=coupon.type==='percentage'?subtotal*Math.min(Number(coupon.value),100)/100:Math.min(subtotal,Number(coupon.value));
      discount=Math.round(discount*100)/100;
    }
    const settings=await getSettings(DB), shipping=Number(settings.shipping_fee||0);
    if(!Number.isFinite(shipping)||shipping<0) return fail('إعدادات التوصيل غير صحيحة',500);
    const code='AS-'+Date.now().toString(36).toUpperCase()+'-'+random(4).toUpperCase();
    const stmts=[];
    if(coupon) {
      stmts.push(DB.prepare(`UPDATE discounts SET uses=uses+1 WHERE id=? AND active=1 AND (max_uses=0 OR uses<max_uses)`).bind(coupon.id));
      stmts.push(DB.prepare(`INSERT INTO order_guards(ok) VALUES(CASE WHEN changes()=1 THEN 1 ELSE 0 END)`));
    }
    const cases=ids.map(()=> 'WHEN ? THEN ?').join(' ');
    const caseArgs=[]; for(const [id,qty] of quantities){caseArgs.push(id,qty);}
    stmts.push(DB.prepare(`UPDATE products SET stock=stock-CASE id ${cases} ELSE 0 END WHERE id IN (${placeholders}) AND CASE id ${ids.map(()=> 'WHEN ? THEN stock>=?').join(' ')} ELSE 0 END`).bind(...caseArgs,...ids,...ids.flatMap(id=>[id,quantities.get(id)])));
    stmts.push(DB.prepare(`INSERT INTO order_guards(ok) VALUES(CASE WHEN changes()=? THEN 1 ELSE 0 END)`).bind(ids.length));
    stmts.push(DB.prepare(`INSERT INTO orders(code,name,phone,address,items,subtotal,shipping,total,notes) VALUES(?,?,?,?,?,?,?,?,?)`).bind(code,name,phone,address,JSON.stringify(items),subtotal,shipping,Math.round((subtotal-discount+shipping)*100)/100,notes));
    stmts.push(DB.prepare('DELETE FROM order_guards'));
    await rollbackBatch(DB,stmts);
    return json({code,items,subtotal,discount,shipping,total:Math.round((subtotal-discount+shipping)*100)/100});
   }
   if ((match=path.match(/^\/api\/orders\/([A-Z0-9-]+)$/)) && method==='GET') {
    const phone=clampText(url.searchParams.get('phone'),20);
    const order=await DB.prepare('SELECT code,status,items,total,created FROM orders WHERE code=? AND phone=?').bind(match[1],phone).first();
    return order?json(order):fail('لم نعثر على طلب بهذه البيانات',404);
   }
   if(!path.startsWith('/api/admin/')) {
    const asset=await env.ASSETS.fetch(req);
    if([ '/', '/index.html', '/admin.html', '/store.js', '/admin.js' ].includes(path) && asset.ok) {
      let body=await asset.text();
      body=body.replaceAll('عطارة أولاد شبل','ماركت وعطارة شومان')
        .replaceAll('أولاد شبل','شومان')
        .replaceAll('اولاد شبل','شومان')
        .replaceAll('AWLAD SHEBL MARKET & ATTAR','SHOMAN MARKET & ATTAR')
        .replaceAll('ماركت وماركت وعطارة شومان','ماركت وعطارة شومان');
      const headers=new Headers(asset.headers);
      headers.delete('content-length'); headers.delete('etag');
      headers.set('cache-control','no-store');
      return new Response(body,{status:asset.status,statusText:asset.statusText,headers});
    }
    return asset;
   }
   const session=await getAdmin(req,env), authError=requireAdmin(session);
   if(authError) return authError;
   if(path==='/api/admin/me' && method==='GET') return json({id:session.admin_id,username:session.username,role:session.role});
   if(path==='/api/admin/images' && method==='POST') {
    const mime=req.headers.get('content-type')||'';
    if(!['image/jpeg','image/png','image/webp'].includes(mime)) return fail('يسمح بصور JPG وPNG وWebP فقط',415);
    const data=await req.arrayBuffer();
    if(data.byteLength<1 || data.byteLength>850000) return fail('حجم الصورة يجب ألا يتجاوز 850KB بعد الضغط',413);
    const result=await DB.prepare('INSERT INTO images(mime,data) VALUES(?,?)').bind(mime,new Uint8Array(data)).run();
    return json({id:result.meta.last_row_id});
   }
   if(path==='/api/admin/dashboard' && method==='GET') {
    const [sales,orders,products,customers,recent,monthly]=await Promise.all([
      DB.prepare("SELECT COALESCE(SUM(total),0) total FROM orders WHERE status!='cancelled'").first(),
      DB.prepare('SELECT COUNT(*) total FROM orders').first(),
      DB.prepare('SELECT COUNT(*) total FROM products').first(),
      DB.prepare('SELECT COUNT(DISTINCT phone) total FROM orders').first(),
      DB.prepare('SELECT id,code,name,phone,total,status,created FROM orders ORDER BY id DESC LIMIT 8').all(),
      DB.prepare("SELECT strftime('%Y-%m',created,'unixepoch') month,COUNT(*) orders,COALESCE(SUM(total),0) sales FROM orders WHERE status!='cancelled' GROUP BY month ORDER BY month DESC LIMIT 6").all()
    ]);
    return json({sales:sales.total,orders:orders.total,products:products.total,customers:customers.total,recent:recent.results,monthly:monthly.results});
   }
   if(path==='/api/admin/managers') {
    const e=requireAdmin(session,true); if(e)return e;
    if(method==='GET') return json((await DB.prepare('SELECT id,username,role FROM admins ORDER BY id').all()).results);
    if(method==='POST') {
      const b=await readJSON(req), username=clampText(b.username,40), password=String(b.password||'');
      if(!/^[\p{L}\p{N}_.-]{3,40}$/u.test(username)||password.length<12||!['admin','manager'].includes(b.role)) return fail('تحقق من اسم المستخدم وكلمة المرور والصلاحية',400);
      const salt=random(16),hash=await passwordHash(password,salt);
      try { const r=await DB.prepare('INSERT INTO admins(username,salt,hash,role) VALUES(?,?,?,?)').bind(username,salt,hash,b.role).run(); return json({id:r.meta.last_row_id}); }
      catch { return fail('اسم المستخدم موجود بالفعل',409); }
    }
   }
   if((match=path.match(/^\/api\/admin\/managers\/(\d+)$/)) && method==='DELETE') {
    const e=requireAdmin(session,true);if(e)return e;
    if(Number(match[1])===Number(session.admin_id)) return fail('لا يمكن حذف حسابك الحالي',400);
    await DB.batch([DB.prepare('DELETE FROM sessions WHERE admin_id=?').bind(match[1]),DB.prepare('DELETE FROM admins WHERE id=?').bind(match[1])]);
    return json({ok:true});
   }
   if(path==='/api/admin/customers' && method==='GET') return json((await DB.prepare('SELECT name,phone,COUNT(*) orders,COALESCE(SUM(total),0) spent,MAX(created) last_order FROM orders GROUP BY phone ORDER BY last_order DESC LIMIT 500').all()).results);
   if(path==='/api/admin/reports' && method==='GET') return json((await DB.prepare("SELECT strftime('%Y-%m',created,'unixepoch') month,COUNT(*) orders,COALESCE(SUM(total),0) sales FROM orders WHERE status!='cancelled' GROUP BY month ORDER BY month DESC LIMIT 12").all()).results);
   if(path==='/api/admin/orders' && method==='GET') return json((await DB.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 500').all()).results);
   if((match=path.match(/^\/api\/admin\/orders\/(\d+)$/)) && method==='PATCH') {
    const b=await readJSON(req);
    if(!['new','preparing','shipped','done','cancelled'].includes(b.status)) return fail('حالة الطلب غير صحيحة',400);
    const current=await DB.prepare('SELECT id,status,items FROM orders WHERE id=?').bind(match[1]).first();
    if(!current) return fail('الطلب غير موجود',404);
    if(current.status==='cancelled' && b.status!=='cancelled') return fail('لا يمكن إعادة تفعيل طلب ملغي؛ أنشئ طلباً جديداً بعد مراجعة المخزون',409);
    if(current.status===b.status) return json({ok:true});
    if(b.status!=='cancelled') {
      await DB.prepare('UPDATE orders SET status=? WHERE id=? AND status!=\'cancelled\'').bind(b.status,match[1]).run();
      return json({ok:true});
    }
    let items;
    try { items=JSON.parse(current.items||'[]'); } catch { return fail('تعذر قراءة تفاصيل الطلب؛ لم يتم إلغاؤه',500); }
    const qty=new Map();
    for(const item of items) if(Number.isInteger(Number(item.id)) && Number(item.qty)>0) qty.set(Number(item.id),(qty.get(Number(item.id))||0)+Number(item.qty));
    const ids=[...qty.keys()];
    const stmts=[DB.prepare("UPDATE orders SET status='cancelled' WHERE id=? AND status!='cancelled'").bind(match[1]),
      DB.prepare('INSERT INTO order_guards(ok) VALUES(CASE WHEN changes()=1 THEN 1 ELSE 0 END)')];
    if(ids.length) {
      const cases=ids.map(()=> 'WHEN ? THEN ?').join(' ');
      stmts.push(DB.prepare(`UPDATE products SET stock=stock+CASE id ${cases} ELSE 0 END WHERE id IN (${ids.map(()=>'?').join(',')})`).bind(...ids.flatMap(id=>[id,qty.get(id)]),...ids));
    }
    stmts.push(DB.prepare('DELETE FROM order_guards'));
    try { await DB.batch(stmts); }
    catch { return fail('تعذر إلغاء الطلب بسبب تحديث متزامن؛ حدّث الصفحة وحاول مرة أخرى',409); }
    return json({ok:true,stock_restored:true});
   }
   if(path==='/api/admin/products' && method==='GET') {
    const limit=Math.min(Math.max(Number(url.searchParams.get('limit'))||100,1),100),page=Math.max(Number(url.searchParams.get('page'))||1,1),offset=(page-1)*limit;
    const [rows,count]=await Promise.all([DB.prepare('SELECT * FROM products ORDER BY id DESC LIMIT ? OFFSET ?').bind(limit,offset).all(),DB.prepare('SELECT COUNT(*) total FROM products').first()]);
    return json({items:rows.results,total:count.total,page,limit});
   }
   if(path==='/api/admin/categories' && method==='GET') return json((await DB.prepare('SELECT * FROM categories ORDER BY sort,id').all()).results);
   if(path==='/api/admin/banners' && method==='GET') return json((await DB.prepare('SELECT * FROM banners ORDER BY sort,id').all()).results);
   if(path==='/api/admin/discounts' && method==='GET') return json((await DB.prepare('SELECT * FROM discounts ORDER BY id DESC').all()).results);
   if(path==='/api/admin/settings' && method==='PUT') {
    const e=requireAdmin(session,true);if(e)return e;
    const b=await readJSON(req), stmts=[];
    for(const [k,v] of Object.entries(b)) if(settingsAllowed.has(k)) {
      if(k==='shipping_fee' && (!Number.isFinite(Number(v))||Number(v)<0)) return fail('رسوم التوصيل غير صحيحة',400);
      stmts.push(DB.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k,String(v??'')));
    }
    if(stmts.length) await DB.batch(stmts);
    return json({ok:true});
   }
   if((match=path.match(/^\/api\/admin\/inventory\/(\d+)$/)) && method==='PATCH') {
    const b=await readJSON(req), stock=Number(b.stock);
    if(!Number.isFinite(stock)||stock<0||stock>10000000) return fail('قيمة المخزون غير صحيحة',400);
    const r=await DB.prepare('UPDATE products SET stock=? WHERE id=?').bind(stock,match[1]).run();
    return r.meta.changes?json({ok:true}):fail('المنتج غير موجود',404);
   }
   if((match=path.match(/^\/api\/admin\/(categories|products|banners|discounts)(?:\/(\d+))?$/))) {
    const [,table,id]=match, allowed=tables[table];
    if(method==='DELETE' && id) {
      if(table==='categories') {
       const used=await DB.prepare('SELECT COUNT(*) n FROM products WHERE category_id=?').bind(id).first();
       if(used.n) return fail('لا يمكن حذف قسم مرتبط بمنتجات. انقل المنتجات لقسم آخر أولاً.',409);
      }
      const r=await DB.prepare(`DELETE FROM ${table} WHERE id=?`).bind(id).run();
      return r.meta.changes?json({ok:true}):fail('العنصر غير موجود',404);
    }
    if(method==='POST'||method==='PUT') {
      const b=await readJSON(req);
      if(table==='categories') { if(!clampText(b.name,80)) return fail('اسم القسم مطلوب',400); const imageId=b.image_id===''||b.image_id==null?null:Number(b.image_id); if(imageId!==null&&(!Number.isInteger(imageId)||imageId<1)) return fail('صورة القسم غير صحيحة',400); b.image_id=imageId; b.name=clampText(b.name,80); }
      if(table==='products') {
       const price=Number(b.price),stock=Number(b.stock),sale=b.sale_price===''||b.sale_price==null?null:Number(b.sale_price);
       if(!clampText(b.name,120)||!Number.isFinite(price)||price<0||!Number.isFinite(stock)||stock<0||!units.includes(b.unit||'piece')) return fail('بيانات المنتج غير صحيحة',400);
       if(sale!==null&&(!Number.isFinite(sale)||sale<0||sale>price)) return fail('سعر الخصم يجب أن يكون أقل من أو يساوي السعر الأساسي',400);
       if(b.category_id!=='' && b.category_id!==null && b.category_id!==undefined) {
        if(!Number.isInteger(Number(b.category_id)) || Number(b.category_id)<1) return fail('القسم المحدد غير صحيح',400);
        const category=await DB.prepare('SELECT id FROM categories WHERE id=?').bind(Number(b.category_id)).first();
        if(!category) return fail('القسم المحدد غير موجود',400);
       }
       let images=b.images??'[]'; if(Array.isArray(images)) images=JSON.stringify(images);
       try { const parsed=JSON.parse(images); if(!Array.isArray(parsed)||parsed.length>12||parsed.some(x=>!Number.isInteger(Number(x))||Number(x)<1)) return fail('قائمة صور المنتج غير صحيحة',400); } catch { return fail('قائمة صور المنتج غير صحيحة',400); }
       Object.assign(b,{name:clampText(b.name,120),description:clampText(b.description,3000),price,sale_price:sale,stock,images,sku:clampText(b.sku,80),unit:b.unit||'piece'});
      }
      if(table==='banners') {
       b.title=clampText(b.title,160);b.subtitle=clampText(b.subtitle,160);b.description=clampText(b.description,500);b.button_text=clampText(b.button_text,40);
       b.button_link=clampText(b.button_link,300);
       if(b.button_link && !b.button_link.startsWith('/') && !/^https:\/\/[a-z0-9.-]+(?::\d+)?(?:\/|$)/i.test(b.button_link)) return fail('رابط البانر يجب أن يكون رابطاً داخلياً أو HTTPS',400);
      }
      if(table==='discounts') {
       b.code=clampText(b.code,40).toUpperCase();
       if(!/^[A-Z0-9_-]{3,40}$/.test(b.code)||!['percentage','fixed'].includes(b.type)||!Number.isFinite(Number(b.value))||Number(b.value)<=0||Number(b.value)>1000000||!Number.isFinite(Number(b.min_subtotal||0))||Number(b.min_subtotal||0)<0||!Number.isInteger(Number(b.max_uses||0))||Number(b.max_uses||0)<0||(b.type==='percentage'&&Number(b.value)>100)) return fail('بيانات كود الخصم غير صحيحة',400);
      }
      const keys=allowed.filter(k=>Object.prototype.hasOwnProperty.call(b,k));
      if(!keys.length) return fail('لا توجد بيانات قابلة للحفظ',400);
      const values=keys.map(k=>b[k]===''?null:b[k]);
      if(method==='POST') {
       try {const r=await DB.prepare(`INSERT INTO ${table}(${keys.join(',')}) VALUES(${keys.map(()=>'?').join(',')})`).bind(...values).run();return json({id:r.meta.last_row_id});}
       catch {return fail('تعذر الحفظ. راجع البيانات أو تأكد من عدم تكرار الكود.',409);}
      }
      if(!id) return fail('معرّف العنصر مطلوب',400);
      try {const r=await DB.prepare(`UPDATE ${table} SET ${keys.map(k=>`${k}=?`).join(',')} WHERE id=?`).bind(...values,id).run();return r.meta.changes?json({ok:true}):fail('العنصر غير موجود',404);}
      catch {return fail('تعذر تحديث البيانات. راجع القيم المدخلة.',400);}
    }
   }
   return fail('المسار غير موجود',404);
  } catch(error) {
   console.error('AWLAD_SHEBL_REQUEST_ERROR', {path, method, message: String(error?.message || error), stack: String(error?.stack || '')});
   return json({error: String(error?.message || 'حدث خطأ داخلي أثناء معالجة الطلب. راجع سجلات Worker.').slice(0,300)},500);
  }
 }
};