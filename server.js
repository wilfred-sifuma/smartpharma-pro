'use strict';
const http = require('node:http'),
    fs = require('node:fs'),
    path = require('node:path'),
    crypto = require('node:crypto'),
    mysql = require('mysql2/promise');
const envFile = path.join(__dirname, '.env');
if (fs.existsSync(envFile))
    for (const line of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) { const m = line.match(/^([A-Z_]+)=(.*)$/); if (m && !process.env[m[1]]) process.env[m[1]] = m[2]; }
const E = process.env;
const db = mysql.createPool({ host: E.MYSQL_HOST || 'localhost', user: E.MYSQL_USER || 'root', password: E.MYSQL_PASSWORD || '', database: E.MYSQL_DATABASE || 'smartpharma', waitForConnections: true, connectionLimit: 10, decimalNumbers: true });
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const pass = (s, salt = crypto.randomBytes(16).toString('hex')) => salt + ':' + crypto.scryptSync(s, salt, 64).toString('hex');
const check = (s, h) => { const [salt, v] = h.split(':'); return !!v && crypto.timingSafeEqual(Buffer.from(v, 'hex'), crypto.scryptSync(s, salt, 64)); };
const json = (res, data, status = 200) => { res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
    res.end(JSON.stringify(data)); };
const fail = (msg, status = 400) => Object.assign(new Error(msg), { status });
const need = (x, msg = 'Required field missing') => { if (x === undefined || x === null || x === '') throw fail(msg); return x; };
const positive = x => { const n = Number(x); if (!Number.isFinite(n) || n <= 0) throw fail('Positive number required'); return n; };
async function body(req) { let s = ''; for await (const c of req) { s += c; if (s.length > 100000) throw fail('Request too large', 413); } try { return s ? JSON.parse(s) : {}; } catch { throw fail('Invalid JSON'); } }
async function auth(req) { const token = (req.headers.authorization || '').replace(/^Bearer /, ''); if (!token) return null; const [r] = await db.execute('SELECT u.id,u.name,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>NOW()', [hash(token)]); return r[0] || null; }

function roles(user, allowed) { if (!user) throw fail('Login required', 401); if (allowed && !allowed.includes(user.role)) throw fail('Permission denied', 403); }
async function audit(user, action, details) { await db.execute('INSERT INTO audit_logs(user_id,action,details) VALUES(?,?,?)', [user?.id || null, action, JSON.stringify(details)]); }
async function message(patient, channel, text, user = null) {
    const [r] = await db.execute('INSERT INTO communications(patient_id,user_id,channel,direction,body,status) VALUES(?,?,?,\'out\',?,\'queued\')', [patient.id, user?.id || null, channel, text]);
    try {
        if (channel === 'sms') { if (!E.AT_API_KEY || !E.AT_USERNAME) throw Error('SMS credentials not configured'); const form = new URLSearchParams({ username: E.AT_USERNAME, to: patient.phone, message: text }); const url = E.AT_SANDBOX === 'false' ? 'https://api.africastalking.com/version1/messaging' : 'https://api.sandbox.africastalking.com/version1/messaging'; const response = await fetch(url, { method: 'POST', headers: { apiKey: E.AT_API_KEY, 'Content-Type': 'application/x-www-form-urlencoded' }, body: form }); if (!response.ok) throw Error('SMS gateway rejected request'); const result = await response.json(); if (!result.SMSMessageData ?.Recipients ?.some(x => x.statusCode === 101)) throw Error('SMS not accepted: ' + JSON.stringify(result).slice(0, 200)); } else if (channel === 'email') { if (!E.SMTP_HOST) throw Error('SMTP not configured');
            await smtpSend(patient.email, text); } else throw Error('Unsupported channel');
        await db.execute('UPDATE communications SET status=\'sent\' WHERE id=?', [r.insertId]);
        return 'sent';
    } catch (e) { await db.execute('UPDATE communications SET status=\'failed\' WHERE id=?', [r.insertId]); return 'failed: ' + e.message; }
}
// SMTP STARTTLS and AUTH PLAIN via built-in TLS/net modules; use a trusted SMTP submission server.
async function smtpSend(to, text) {
    if (!E.SMTP_HOST || !E.SMTP_USER || !E.SMTP_PASSWORD || !E.SMTP_FROM) throw Error('SMTP credentials missing');
    const net = require('node:net'),
        tls = require('node:tls');
    const port = Number(E.SMTP_PORT || 587);
    if (![465, 587].includes(port)) throw Error('Use SMTP TLS port 465 or STARTTLS port 587');
    let sock = port === 465 ? tls.connect({ host: E.SMTP_HOST, port, servername: E.SMTP_HOST }) : net.connect(port, E.SMTP_HOST);
    let buffer = '',
        lines = [],
        pending = null;
    const onData = c => { buffer += c.toString(); let parts = buffer.split('\r\n');
        buffer = parts.pop(); for (const line of parts) { lines.push(line); if (/^\d{3} /.test(line) && pending) { const cb = pending;
                pending = null;
                cb(lines.join('\n'));
                lines = []; } } };
    sock.on('data', onData);
    async function read() { return await new Promise((resolve, reject) => { const timer = setTimeout(() => { pending = null;
                reject(Error('SMTP timeout')); }, 12000);
            pending = v => { clearTimeout(timer);
                resolve(v); }; }); }
    async function send(command, ok) { sock.write(command + '\r\n'); const r = await read(); if (!ok.some(code => r.startsWith(code))) throw Error('SMTP rejected command: ' + r.slice(0, 100)); return r; }
    try {
        if (!((await read()).startsWith('220'))) throw Error('SMTP greeting failed');
        await send('EHLO localhost', ['250']);
        if (port === 587) { await send('STARTTLS', ['220']);
            sock.removeListener('data', onData); const secure = tls.connect({ socket: sock, servername: E.SMTP_HOST });
            await new Promise((resolve, reject) => { secure.once('secureConnect', resolve);
                secure.once('error', reject); });
            sock = secure;
            sock.on('data', onData);
            await send('EHLO localhost', ['250']); }
        await send('AUTH PLAIN ' + Buffer.from('\0' + E.SMTP_USER + '\0' + E.SMTP_PASSWORD).toString('base64'), ['235']);
        if (!/^[^\r\n<>]+@[^\r\n<>]+$/.test(to) || !/^[^\r\n<>]+@[^\r\n<>]+$/.test(E.SMTP_FROM)) throw Error('Invalid email address');
        await send('MAIL FROM:<' + E.SMTP_FROM + '>', ['250']);
        await send('RCPT TO:<' + to + '>', ['250', '251']);
        await send('DATA', ['354']);
        const payload = 'From: ' + E.SMTP_FROM + '\r\nTo: ' + to + '\r\nSubject: SmartPharma reminder\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n' + text.replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..') + '\r\n.';
        await send(payload, ['250']);
    } finally { sock.destroy(); }
}
async function finalize(conn, saleId) { const [
        [sale]
    ] = await conn.execute('SELECT * FROM sales WHERE id=? FOR UPDATE', [saleId]); if (!sale || sale.status !== 'pending') throw fail('Sale already processed or missing', 409); const [
        [p]
    ] = await conn.execute('SELECT COALESCE(SUM(amount),0) amount FROM payments WHERE sale_id=? AND status=\'verified\'', [saleId]); if (p.amount + 0.001 < sale.total) return false; const [items] = await conn.execute('SELECT * FROM sale_items WHERE sale_id=?', [saleId]); for (const item of items) { let left = item.qty; const [batches] = await conn.execute('SELECT * FROM batches WHERE medicine_id=? AND qty>0 AND expiry>=CURRENT_DATE ORDER BY expiry,id FOR UPDATE', [item.medicine_id]); for (const b of batches) { const n = Math.min(left, b.qty); if (n) { await conn.execute('UPDATE batches SET qty=qty-? WHERE id=?', [n, b.id]);
                await conn.execute('INSERT INTO stock_movements(batch_id,change_qty,reason,reference_id) VALUES(?, ?,\'sale\',?)', [b.id, -n, saleId]);
                left -= n; } if (!left) break; } if (left) throw fail('Insufficient non-expired stock for medicine ' + item.medicine_id, 409); }
    await conn.execute('UPDATE sales SET status=\'paid\' WHERE id=?', [saleId]); return true; }
async function tx(fn) { const c = await db.getConnection(); try { await c.beginTransaction(); const result = await fn(c);
        await c.commit(); return result; } catch (e) { await c.rollback(); throw e; } finally { c.release(); } }
async function mpesaPush(sale, phone) { if (!E.MPESA_KEY || !E.MPESA_SECRET || !E.MPESA_PASSKEY || !E.MPESA_SHORTCODE || !E.MPESA_CALLBACK_URL || !E.MPESA_CALLBACK_TOKEN) throw fail('M-Pesa credentials and HTTPS callback URL required'); if (!/^https:\/\//.test(E.MPESA_CALLBACK_URL)) throw fail('HTTPS callback required'); if (!/^254[17]\d{8}$/.test(phone)) throw fail('Use phone format 2547XXXXXXXX'); const host = E.MPESA_ENV === 'production' ? 'https://api.safaricom.co.ke' : 'https://sandbox.safaricom.co.ke'; const tokenRes = await fetch(host + '/oauth/v1/generate?grant_type=client_credentials', { headers: { Authorization: 'Basic ' + Buffer.from(E.MPESA_KEY + ':' + E.MPESA_SECRET).toString('base64') } }); if (!tokenRes.ok) throw fail('M-Pesa authentication failed', 502); const { access_token } = await tokenRes.json(); const timestamp = new Intl.DateTimeFormat('en-GB', { timeZone: 'Africa/Nairobi', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).format(new Date()).replace(/\D/g, ''); const payload = { BusinessShortCode: E.MPESA_SHORTCODE, Password: Buffer.from(E.MPESA_SHORTCODE + E.MPESA_PASSKEY + timestamp).toString('base64'), Timestamp: timestamp, TransactionType: 'CustomerPayBillOnline', Amount: Math.round(sale.total), PartyA: phone, PartyB: E.MPESA_SHORTCODE, PhoneNumber: phone, CallBackURL: E.MPESA_CALLBACK_URL + (E.MPESA_CALLBACK_URL.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(E.MPESA_CALLBACK_TOKEN), AccountReference: 'SALE' + sale.id, TransactionDesc: 'Pharmacy sale' }; const r = await fetch(host + '/mpesa/stkpush/v1/processrequest', { method: 'POST', headers: { Authorization: 'Bearer ' + access_token, 'Content-Type': 'application/json' }, body: JSON.stringify(payload) }); const data = await r.json(); if (!r.ok || data.ResponseCode !== '0') throw fail('STK request rejected: ' + (data.errorMessage || data.ResponseDescription || 'unknown'), 502); return data; }
async function handle(req, res) {
    const url = new URL(req.url, 'http://localhost'),
        p = url.pathname,
        m = req.method;
    res.setHeader('X-Frame-Options', 'DENY');
    if (p === '/') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(fs.readFileSync(path.join(__dirname, 'public/index.html'))); }
    if (p === '/app.js') { res.writeHead(200, { 'Content-Type': 'application/javascript' }); return res.end(fs.readFileSync(path.join(__dirname, 'public/app.js'))); }
    if (p === '/style.css') { res.writeHead(200, { 'Content-Type': 'text/css' }); return res.end(fs.readFileSync(path.join(__dirname, 'public/style.css'))); }
    if (!p.startsWith('/api/')) throw fail('Not found', 404);
    if (p === '/api/mpesa/callback' && m === 'POST') { if (!E.MPESA_CALLBACK_TOKEN || url.searchParams.get('token') !== E.MPESA_CALLBACK_TOKEN) throw fail('Unauthorized callback', 403); const cb = (await body(req)).Body ?.stkCallback; if (!cb ?.CheckoutRequestID) throw fail('Invalid callback');
        await tx(async c => { const [
                [pay]
            ] = await c.execute('SELECT * FROM payments WHERE checkout_id=? FOR UPDATE', [cb.CheckoutRequestID]); if (!pay || pay.status !== 'pending') return; const items = cb.CallbackMetadata ?.Item || []; const val = n => items.find(i => i.Name === n) ?.Value; if (cb.ResultCode === 0 && Number(val('Amount')) === Number(pay.amount) && val('MpesaReceiptNumber')) { await c.execute('UPDATE payments SET status=\'verified\',reference=? WHERE id=?', [String(val('MpesaReceiptNumber')), pay.id]);
                await finalize(c, pay.sale_id); } else await c.execute('UPDATE payments SET status=\'failed\' WHERE id=?', [pay.id]); }); return json(res, { ResultCode: 0, ResultDesc: 'Accepted' }); }
    if (p === '/api/login' && m === 'POST') { const b = await body(req); const [rows] = await db.execute('SELECT * FROM users WHERE email=?', [need(b.email)]); if (!rows[0] || !check(String(b.password || ''), rows[0].password_hash)) throw fail('Invalid credentials', 401); const token = crypto.randomBytes(32).toString('hex');
        await db.execute('INSERT INTO sessions VALUES(?,?,DATE_ADD(NOW(),INTERVAL 8 HOUR))', [hash(token), rows[0].id]); return json(res, { token, user: { name: rows[0].name, role: rows[0].role } }); }
    const user = await auth(req);
    roles(user);
    if (p === '/api/me') return json(res, user);
    if (p === '/api/dashboard') { const [
            [med]
        ] = await db.query('SELECT COUNT(*) medicines FROM medicines'); const [
            [stock]
        ] = await db.query('SELECT COALESCE(SUM(qty),0) stock FROM batches WHERE expiry>=CURRENT_DATE'); const [
            [sales]
        ] = await db.query("SELECT COALESCE(SUM(total),0) revenue FROM sales WHERE status='paid'"); const [
            [expenses]
        ] = await db.query('SELECT COALESCE(SUM(amount),0) expenses FROM expenses'); return json(res, {...med, ...stock, ...sales, ...expenses }); }
    const lists = { 'medicines': 'SELECT m.*,COALESCE(SUM(CASE WHEN b.expiry>=CURRENT_DATE THEN b.qty ELSE 0 END),0) stock FROM medicines m LEFT JOIN batches b ON b.medicine_id=m.id GROUP BY m.id ORDER BY m.name', 'patients': 'SELECT * FROM patients ORDER BY id DESC', 'suppliers': 'SELECT * FROM suppliers ORDER BY id DESC', 'orders': 'SELECT o.*,s.name supplier FROM purchase_orders o JOIN suppliers s ON s.id=o.supplier_id ORDER BY o.id DESC', 'sales': 'SELECT * FROM sales ORDER BY id DESC', 'payments': 'SELECT * FROM payments ORDER BY id DESC', 'progress': 'SELECT p.*,t.name patient FROM progress p JOIN patients t ON t.id=p.patient_id ORDER BY p.id DESC', 'communications': 'SELECT c.*,t.name patient FROM communications c JOIN patients t ON t.id=c.patient_id ORDER BY c.id DESC LIMIT 200', 'expenses': 'SELECT * FROM expenses ORDER BY id DESC', 'payroll': 'SELECT p.*,u.name employee FROM payroll p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC', 'employees': 'SELECT id,name,email,role FROM users ORDER BY id DESC', 'prescriptions': 'SELECT r.*,p.name patient,m.name medicine FROM prescriptions r JOIN patients p ON p.id=r.patient_id JOIN medicines m ON m.id=r.medicine_id ORDER BY r.id DESC' };
    if (m === 'GET' && p === '/api/restock') { const [rows] = await db.query("SELECT m.id,m.name,m.reorder_level,COALESCE((SELECT SUM(qty) FROM batches WHERE medicine_id=m.id AND expiry>=CURRENT_DATE),0) stock,COALESCE((SELECT SUM(si.qty)/GREATEST(1,DATEDIFF(CURRENT_DATE,DATE(MIN(s.created_at)))+1) FROM sale_items si JOIN sales s ON s.id=si.sale_id WHERE si.medicine_id=m.id AND s.status='paid' AND s.created_at>=DATE_SUB(NOW(),INTERVAL 30 DAY)),0) daily_demand FROM medicines m"); return json(res, rows.map(r => ({...r, suggested_qty: Math.max(0, Math.ceil(Math.max(r.reorder_level, r.daily_demand * 7) - r.stock)) }))); }
    if (m === 'GET' && p === '/api/top') { const [r] = await db.query("SELECT m.name,SUM(si.qty) units FROM sale_items si JOIN sales s ON s.id=si.sale_id JOIN medicines m ON m.id=si.medicine_id WHERE s.status='paid' GROUP BY m.id ORDER BY units DESC LIMIT 20"); return json(res, r); }
    if (m === 'GET' && lists[p.slice(5)]) { const restricted = ['payroll', 'expenses', 'payments', 'employees']; if (restricted.includes(p.slice(5))) roles(user, ['admin', 'manager', 'accountant']); return json(res, (await db.query(lists[p.slice(5)]))[0]); }
    if (m !== 'POST') throw fail('Not found', 404);
    const b = await body(req);
    if (p === '/api/patients') { roles(user, ['admin', 'manager', 'nurse', 'pharmacist', 'attendant']); const [r] = await db.execute('INSERT INTO patients(name,phone,email,consent_sms,consent_email) VALUES(?,?,?,?,?)', [need(b.name), b.phone || null, b.email || null, !!b.consent_sms, !!b.consent_email]); return json(res, { id: r.insertId }); }
    if (p === '/api/medicines') { roles(user, ['admin', 'manager', 'pharmacist', 'storekeeper']); const [r] = await db.execute('INSERT INTO medicines(name,category,price,cost,reorder_level,prescription_required) VALUES(?,?,?,?,?,?)', [need(b.name), b.category || '', positive(b.price), Number(b.cost) || 0, Math.max(0, Number(b.reorder_level) || 0), !!b.prescription_required]);
        await audit(user, 'medicine_created', r.insertId); return json(res, { id: r.insertId }); }
    if (p === '/api/batches') { roles(user, ['admin', 'manager', 'storekeeper']); const result = await tx(async c => { const qty = Math.floor(positive(b.qty)); const [r] = await c.execute('INSERT INTO batches(medicine_id,batch_code,qty,expiry) VALUES(?,?,?,?)', [need(b.medicine_id), need(b.batch_code), qty, need(b.expiry)]);
            await c.execute('INSERT INTO stock_movements(batch_id,change_qty,reason,actor_id) VALUES(?,?,?,?)', [r.insertId, qty, 'opening_stock', user.id]); return { id: r.insertId }; });
        await audit(user, 'batch_created', result); return json(res, result); }
    if (p === '/api/suppliers') { roles(user, ['admin', 'manager', 'storekeeper']); const [r] = await db.execute('INSERT INTO suppliers(name,phone) VALUES(?,?)', [need(b.name), b.phone || null]); return json(res, { id: r.insertId }); }
    if (p === '/api/orders') { roles(user, ['admin', 'manager', 'storekeeper']); const result = await tx(async c => { const [r] = await c.execute('INSERT INTO purchase_orders(supplier_id) VALUES(?)', [need(b.supplier_id)]); for (const item of need(b.items)) { await c.execute('INSERT INTO purchase_items(order_id,medicine_id,qty_ordered,unit_cost) VALUES(?,?,?,?)', [r.insertId, item.medicine_id, Math.floor(positive(item.qty)), positive(item.unit_cost)]); } return { id: r.insertId }; }); return json(res, result); }
    if (p === '/api/orders/approve') { roles(user, ['admin', 'manager']);
        await db.execute("UPDATE purchase_orders SET status='approved' WHERE id=? AND status='pending'", [need(b.order_id)]); return json(res, { ok: true }); }
    if (p === '/api/orders/receive') { roles(user, ['admin', 'manager', 'storekeeper']); const result = await tx(async c => { const [
                [item]
            ] = await c.execute('SELECT pi.*,po.status FROM purchase_items pi JOIN purchase_orders po ON po.id=pi.order_id WHERE pi.id=? FOR UPDATE', [need(b.item_id)]); if (!item || !['approved', 'partial'].includes(item.status)) throw fail('Order not approved'); const qty = Math.floor(positive(b.qty)); if (qty > item.qty_ordered - item.qty_received) throw fail('Over-delivery'); let [
                [batch]
            ] = await c.execute('SELECT id FROM batches WHERE medicine_id=? AND batch_code=? FOR UPDATE', [item.medicine_id, need(b.batch_code)]); if (!batch) { const [r] = await c.execute('INSERT INTO batches(medicine_id,batch_code,qty,expiry) VALUES(?,?,0,?)', [item.medicine_id, b.batch_code, need(b.expiry)]);
                batch = { id: r.insertId }; }
            await c.execute('UPDATE batches SET qty=qty+? WHERE id=?', [qty, batch.id]);
            await c.execute('UPDATE purchase_items SET qty_received=qty_received+? WHERE id=?', [qty, item.id]);
            await c.execute('INSERT INTO stock_movements(batch_id,change_qty,reason,reference_id,actor_id) VALUES(?,?,\'delivery\',?,?)', [batch.id, qty, item.order_id, user.id]); const [
                [remaining]
            ] = await c.execute('SELECT SUM(qty_ordered-qty_received) n FROM purchase_items WHERE order_id=?', [item.order_id]);
            await c.execute('UPDATE purchase_orders SET status=? WHERE id=?', [remaining.n === 0 ? 'delivered' : 'partial', item.order_id]); return { received: qty }; }); return json(res, result); }
    if (p === '/api/sales') { roles(user, ['admin', 'manager', 'pharmacist', 'attendant']); const result = await tx(async c => { let total = 0; const items = need(b.items); if (!Array.isArray(items) || !items.length) throw fail('Items required'); const entries = []; for (const i of items) { const [
                    [med]
                ] = await c.execute('SELECT * FROM medicines WHERE id=?', [need(i.medicine_id)]); if (!med) throw fail('Medicine not found'); if (med.prescription_required && user.role === 'attendant') throw fail('Pharmacist required for prescription medicine', 403); const qty = Math.floor(positive(i.qty)); const [
                    [available]
                ] = await c.execute('SELECT COALESCE(SUM(qty),0) n FROM batches WHERE medicine_id=? AND expiry>=CURRENT_DATE', [med.id]); if (available.n < qty) throw fail('Insufficient stock: ' + med.name);
                total += qty * med.price;
                entries.push({ med, qty }); } const [r] = await c.execute('INSERT INTO sales(patient_id,total,created_by) VALUES(?,?,?)', [b.patient_id || null, total, user.id]); for (const i of entries) await c.execute('INSERT INTO sale_items(sale_id,medicine_id,qty,price) VALUES(?,?,?,?)', [r.insertId, i.med.id, i.qty, i.med.price]); return { id: r.insertId, total }; }); return json(res, result); }
    if (p === '/api/payments') { roles(user, ['admin', 'manager', 'attendant', 'accountant']); const [
            [sale]
        ] = await db.execute('SELECT * FROM sales WHERE id=?', [need(b.sale_id)]); if (!sale || sale.status !== 'pending') throw fail('Sale not pending'); const amount = positive(b.amount); if (amount > sale.total) throw fail('Amount exceeds sale total'); if (b.method === 'mpesa') { if (Math.abs(amount - sale.total) > 0.01) throw fail('STK payment must cover entire sale'); const data = await mpesaPush(sale, need(b.phone));
            await db.execute('INSERT INTO payments(sale_id,method,amount,checkout_id) VALUES(?,\'mpesa\',?,?)', [sale.id, amount, data.CheckoutRequestID]); return json(res, { pending: true, checkout_id: data.CheckoutRequestID }); } if (!['cash', 'bank'].includes(b.method)) throw fail('Invalid payment method'); const result = await tx(async c => { const [
                [locked]
            ] = await c.execute('SELECT * FROM sales WHERE id=? FOR UPDATE', [sale.id]); if (locked.status !== 'pending') throw fail('Sale no longer pending', 409);
            await c.execute('INSERT INTO payments(sale_id,method,amount,status,reference) VALUES(?,?,?,?,?)', [sale.id, b.method, amount, b.method === 'cash' ? 'verified' : 'pending', b.reference || null]); if (b.method === 'cash') await finalize(c, sale.id); return { status: b.method === 'cash' ? 'verified' : 'pending_bank_verification' }; }); return json(res, result); }
    if (p === '/api/payments/verify-bank') { roles(user, ['admin', 'accountant']);
        await tx(async c => { const [
                [pay]
            ] = await c.execute('SELECT * FROM payments WHERE id=? FOR UPDATE', [need(b.payment_id)]); if (!pay || pay.method !== 'bank' || pay.status !== 'pending') throw fail('Invalid bank payment');
            await c.execute("UPDATE payments SET status='verified' WHERE id=?", [pay.id]);
            await finalize(c, pay.sale_id); });
        await audit(user, 'bank_verified', b.payment_id); return json(res, { ok: true }); }
    if (p === '/api/prescriptions') { roles(user, ['admin', 'pharmacist', 'nurse']); if (!b.confirmed_authorization) throw fail('Clinical authorization confirmation required'); const interval = Math.floor(positive(b.interval_hours)),
            doses = Math.floor(positive(b.doses_total)); if (interval > 720 || doses > 1000) throw fail('Schedule out of range'); const start = new Date(need(b.starts_at)); if (!Number.isFinite(start.getTime())) throw fail('Invalid start date'); const result = await tx(async c => { const [r] = await c.execute('INSERT INTO prescriptions(patient_id,medicine_id,directions,interval_hours,doses_total,starts_at,approved_by) VALUES(?,?,?,?,?,?,?)', [need(b.patient_id), need(b.medicine_id), need(b.directions), interval, doses, start, user.id]); for (let i = 0; i < doses; i++) await c.execute('INSERT INTO reminders(prescription_id,dose_number,due_at) VALUES(?,?,?)', [r.insertId, i + 1, new Date(start.getTime() + i * interval * 3600000)]); return { id: r.insertId, reminders: doses }; }); return json(res, result); }
    if (p === '/api/progress') { roles(user, ['admin', 'nurse', 'pharmacist', 'attendant']); const [r] = await db.execute('INSERT INTO progress(patient_id,prescription_id,feeling,note) VALUES(?,?,?,?)', [need(b.patient_id), b.prescription_id || null, need(b.feeling), b.note || '']); return json(res, { id: r.insertId }); }
    if (p === '/api/messages') { roles(user, ['admin', 'nurse', 'pharmacist']); const [
            [patient]
        ] = await db.execute('SELECT * FROM patients WHERE id=?', [need(b.patient_id)]); if (!patient) throw fail('Patient not found'); if (b.channel === 'sms' && !patient.consent_sms || b.channel === 'email' && !patient.consent_email) throw fail('Patient has not opted into this channel'); const status = await message(patient, need(b.channel), need(b.text), user); return json(res, { status }); }
    if (p === '/api/expenses') { roles(user, ['admin', 'accountant', 'manager']); const [r] = await db.execute('INSERT INTO expenses(category,amount,note) VALUES(?,?,?)', [need(b.category), positive(b.amount), b.note || '']); return json(res, { id: r.insertId }); }
    if (p === '/api/payroll') { roles(user, ['admin', 'accountant']); const [r] = await db.execute('INSERT INTO payroll(user_id,period,basic,allowances,deductions) VALUES(?,?,?,?,?)', [need(b.user_id), need(b.period), positive(b.basic), Number(b.allowances) || 0, Number(b.deductions) || 0]); return json(res, { id: r.insertId }); }
    throw fail('Not found', 404);
}
async function reminderTick() { const [rows] = await db.query('SELECT r.id,r.prescription_id,r.dose_number,p.id patient_id,p.name,p.phone,p.email,p.consent_sms,p.consent_email,m.name medicine,pr.directions FROM reminders r JOIN prescriptions pr ON pr.id=r.prescription_id JOIN patients p ON p.id=pr.patient_id JOIN medicines m ON m.id=pr.medicine_id WHERE r.sent_at IS NULL AND r.due_at<=NOW() ORDER BY r.id LIMIT 50'); for (const r of rows) { const text = `SmartPharma reminder for ${r.name}: scheduled dose ${r.dose_number} of ${r.medicine}. Follow your clinician's instructions: ${r.directions}. Reply to your nurse or contact the pharmacy if you have concerns. How are you feeling?`; if (r.consent_sms && r.phone) await message({ id: r.patient_id, phone: r.phone }, 'sms', text); if (r.consent_email && r.email) await message({ id: r.patient_id, email: r.email }, 'email', text);
        await db.execute('UPDATE reminders SET sent_at=NOW() WHERE id=?', [r.id]); } }
async function bootstrap() { if (!E.ADMIN_EMAIL || !E.ADMIN_PASSWORD || E.ADMIN_PASSWORD.length < 12) throw Error('Set ADMIN_EMAIL and ADMIN_PASSWORD (12+ chars) in .env'); const [
        [r]
    ] = await db.query('SELECT COUNT(*) n FROM users'); if (!r.n) await db.execute("INSERT INTO users(name,email,password_hash,role) VALUES('Administrator',?,?,'admin')", [E.ADMIN_EMAIL, pass(E.ADMIN_PASSWORD)]); }
bootstrap().then(() => { http.createServer((req, res) => handle(req, res).catch(e => { console.error(e.message); if (!res.headersSent) json(res, { error: e.status ? e.message : 'Server error' }, e.status || 500); })).listen(Number(E.PORT || 3000), () => console.log('SmartPharma at http://localhost:' + (E.PORT || 3000)));
    setInterval(() => reminderTick().catch(e => console.error('Reminders:', e.message)), 60000);
    reminderTick().catch(console.error); }).catch(e => { console.error('Startup failed:', e.message);
    process.exit(1); });



