const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const { listStores, getStoreById, getStoreBySlug, createStore, updateStore, deleteStore, verifyStoreLogin, createPayment, listPayments, updatePaymentStatus, getFinanceSummary, getFinanceChart } = require('./db');
const app = express();
const PORT = process.env.PORT || 10000;
const BASE_URL = process.env.BASE_URL || '';
const ADMIN_USER = process.env.ADMIN_USER || 'produtor';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '123456';
const SESSION_SECRET = process.env.SESSION_SECRET || 'troque-esta-chave';
const WHATSAPP_TOKEN = process.env.WHATSAPP_TOKEN || '';
const WHATSAPP_PHONE_NUMBER_ID = process.env.WHATSAPP_PHONE_NUMBER_ID || '';
const WHATSAPP_TEMPLATE_NAME = process.env.WHATSAPP_TEMPLATE_NAME || 'cobranca_loja';
const WHATSAPP_TEMPLATE_LANG = process.env.WHATSAPP_TEMPLATE_LANG || 'pt_BR';
const PUBLIC_DIR = path.join(__dirname, 'public');
app.set('trust proxy', 1);
function baseUrl(req){ return BASE_URL || `${req.protocol}://${req.get('host')}`; }
function todayYmd(){ return new Date().toISOString().slice(0,10); }
function brlFromCents(cents){ return (Number(cents || 0)/100).toFixed(2).replace('.', ','); }
function paymentLinkForStore(store, req){ return `${baseUrl(req)}/s/${store.slug}`; }
async function sendWhatsAppCharge(store, payment, req){
  if(!WHATSAPP_TOKEN || !WHATSAPP_PHONE_NUMBER_ID) return { ok:false, error:'Integração do WhatsApp não configurada no servidor.' };
  if(!store.phone) return { ok:false, error:'A loja não possui WhatsApp cadastrado.' };
  const payload = {
    messaging_product: 'whatsapp',
    to: String(store.phone).replace(/\D+/g,''),
    type: 'template',
    template: {
      name: WHATSAPP_TEMPLATE_NAME,
      language: { code: WHATSAPP_TEMPLATE_LANG },
      components: [
        { type:'body', parameters: [
          { type:'text', text: store.name },
          { type:'text', text: brlFromCents(payment.amountCents) },
          { type:'text', text: payment.dueAt || todayYmd() },
          { type:'text', text: paymentLinkForStore(store, req) }
        ] }
      ]
    }
  };
  const res = await fetch(`https://graph.facebook.com/v23.0/${WHATSAPP_PHONE_NUMBER_ID}/messages`, {
    method:'POST',
    headers:{ 'Content-Type':'application/json', 'Authorization':`Bearer ${WHATSAPP_TOKEN}` },
    body: JSON.stringify(payload)
  });
  const data = await res.json().catch(()=>({}));
  if(!res.ok) return { ok:false, error:data.error?.message || 'Falha ao enviar WhatsApp.' };
  return { ok:true, messageId:data.messages?.[0]?.id || '' };
}
async function runAutomaticChargeReminders(fakeReq){
  const req = fakeReq || { protocol:'https', get:()=>BASE_URL.replace(/^https?:\/\//,'') };
  const today = todayYmd();
  const duePayments = listPayments({ status:'pending' }).filter(p => p.dueAt && p.dueAt <= today && (!p.whatsappSentAt || String(p.whatsappSentAt).slice(0,10) !== today));
  for(const payment of duePayments){
    const store = getStoreById(payment.storeId, baseUrl(req));
    if(!store || store.status !== 'ativo') continue;
    const result = await sendWhatsAppCharge(store, payment, req);
    if(result.ok){
      updatePaymentStatus(payment.id, payment.status, { whatsappSentAt:new Date().toISOString(), whatsappMessageId:result.messageId, remindersCount:(payment.remindersCount||0)+1, notes:`Cobrança enviada por WhatsApp em ${new Date().toLocaleString('pt-BR')}` });
    }
  }
}
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy:false, crossOriginEmbedderPolicy:false }));
app.use(express.json({ limit:'10mb' }));
app.use(express.urlencoded({ extended:true, limit:'10mb' }));
app.use(session({ secret:SESSION_SECRET, resave:false, saveUninitialized:false, cookie:{ httpOnly:true, sameSite:'lax', secure:process.env.NODE_ENV==='production', maxAge: 1000*60*60*12 } }));
const authLimiter = rateLimit({ windowMs: 15*60*1000, max: 20, standardHeaders:true, legacyHeaders:false, message:{ error:'Muitas tentativas. Aguarde e tente novamente.' } });
app.get('/health', (_req,res)=>res.json({ ok:true }));
function requireAdmin(req,res,next){ if(req.session?.adminLoggedIn) return next(); return res.redirect('/admin-login.html'); }
function requireAdminApi(req,res,next){ if(req.session?.adminLoggedIn) return next(); return res.status(401).json({ error:'unauthorized' }); }
function requireClientApi(req,res,next){ if(req.session?.clientStoreId) return next(); return res.status(401).json({ error:'unauthorized' }); }
app.get('/', (req,res)=> req.session?.adminLoggedIn ? res.redirect('/index.html') : res.redirect('/admin-login.html'));
app.get('/s/:slug', (req,res)=> res.redirect(`/login-loja.html?loja=${encodeURIComponent(req.params.slug)}`));
app.post('/api/admin/login', authLimiter, (req,res)=>{
  const { username, password } = req.body || {};
  if(username === ADMIN_USER && password === ADMIN_PASSWORD){
    req.session.adminLoggedIn = true;
    const stores = listStores(baseUrl(req));
    if(!req.session.activeStoreId && stores[0]) req.session.activeStoreId = stores[0].id;
    return res.json({ ok:true, username:ADMIN_USER });
  }
  return res.status(401).json({ error:'Login inválido' });
});
app.post('/api/admin/logout', requireAdminApi, (req,res)=> req.session.destroy(()=> res.json({ ok:true })));
app.get('/api/admin/session', (req,res)=>{
  if(!req.session?.adminLoggedIn) return res.status(401).json({ error:'unauthorized' });
  const active = (req.session.activeStoreId && getStoreById(req.session.activeStoreId, baseUrl(req))) || listStores(baseUrl(req))[0] || null;
  if(active && !req.session.activeStoreId) req.session.activeStoreId = active.id;
  res.json({ ok:true, username:ADMIN_USER, activeStore: active });
});
app.get('/api/admin/stores', requireAdminApi, (req,res)=> res.json({ stores:listStores(baseUrl(req)), activeStoreId:req.session.activeStoreId || '' }));
app.post('/api/admin/stores', requireAdminApi, (req,res)=>{ const store = createStore(req.body || {}, baseUrl(req)); req.session.activeStoreId = store.id; res.status(201).json({ store }); });
app.put('/api/admin/stores/:id', requireAdminApi, (req,res)=>{ const store = updateStore(req.params.id, req.body || {}, baseUrl(req)); if(!store) return res.status(404).json({ error:'Loja não encontrada' }); res.json({ store }); });
app.delete('/api/admin/stores/:id', requireAdminApi, (req,res)=>{ deleteStore(req.params.id); const stores = listStores(baseUrl(req)); req.session.activeStoreId = stores[0]?.id || ''; res.json({ ok:true, activeStoreId:req.session.activeStoreId }); });
app.post('/api/admin/stores/:id/activate', requireAdminApi, (req,res)=>{ const store = getStoreById(req.params.id, baseUrl(req)); if(!store) return res.status(404).json({ error:'Loja não encontrada' }); req.session.activeStoreId = store.id; res.json({ ok:true, activeStoreId:store.id, store }); });
app.get('/api/admin/finance/summary', requireAdminApi, (req,res)=> res.json(getFinanceSummary()));
app.get('/api/admin/finance/chart', requireAdminApi, (req,res)=> res.json(getFinanceChart(6)));
app.get('/api/admin/payments', requireAdminApi, (req,res)=> res.json({ payments: listPayments({ storeId: req.query.storeId || '', status: req.query.status || '' }) }));
app.post('/api/admin/payments', requireAdminApi, (req,res)=> { const payment = createPayment(req.body || {}); res.status(201).json({ payment }); });
app.post('/api/admin/payments/:id/mark-paid', requireAdminApi, (req,res)=> { const payment = updatePaymentStatus(req.params.id, 'paid', req.body || {}); if(!payment) return res.status(404).json({ error:'Cobrança não encontrada' }); res.json({ payment }); });
app.post('/api/admin/payments/:id/mark-overdue', requireAdminApi, (req,res)=> { const payment = updatePaymentStatus(req.params.id, 'overdue', req.body || {}); if(!payment) return res.status(404).json({ error:'Cobrança não encontrada' }); res.json({ payment }); });
app.post('/api/admin/payments/:id/send-whatsapp', requireAdminApi, async (req,res)=>{ const payment = listPayments({}).find(p=>p.id===req.params.id); if(!payment) return res.status(404).json({ error:'Cobrança não encontrada' }); const store = getStoreById(payment.storeId, baseUrl(req)); if(!store) return res.status(404).json({ error:'Loja não encontrada' }); const result = await sendWhatsAppCharge(store, payment, req); if(!result.ok) return res.status(400).json(result); const updated = updatePaymentStatus(payment.id, payment.status, { whatsappSentAt:new Date().toISOString(), whatsappMessageId:result.messageId, remindersCount:(payment.remindersCount||0)+1, notes:`Cobrança enviada por WhatsApp em ${new Date().toLocaleString('pt-BR')}` }); return res.json({ ok:true, payment:updated }); });
app.post('/api/admin/payments/send-whatsapp-due', requireAdminApi, async (req,res)=>{ await runAutomaticChargeReminders(req); res.json({ ok:true }); });
app.post('/api/public/login', authLimiter, (req,res)=>{
  const { slug, login, password } = req.body || {};
  const result = verifyStoreLogin(slug, login, password);
  if(!result.ok){
    if(result.code === 'not_found') return res.status(404).json({ error:'Loja não encontrada' });
    if(result.code === 'license_inactive') return res.status(403).json({ error:'Licença da loja inativa ou expirada' });
    return res.status(401).json({ error:'Login ou senha incorretos' });
  }
  req.session.clientStoreId = result.row.id;
  req.session.clientStoreSlug = result.row.slug;
  res.json({ ok:true, store:getStoreById(result.row.id, baseUrl(req)) });
});
app.post('/api/public/logout', requireClientApi, (req,res)=>{ delete req.session.clientStoreId; delete req.session.clientStoreSlug; res.json({ ok:true }); });
app.get('/api/public/store/:slug', (req,res)=>{ const store = getStoreBySlug(req.params.slug, baseUrl(req)); if(!store) return res.status(404).json({ error:'Loja não encontrada' }); res.json({ store }); });
app.get('/api/public/session-store', (req,res)=>{ const store = req.session?.clientStoreId ? getStoreById(req.session.clientStoreId, baseUrl(req)) : null; if(!store) return res.status(401).json({ error:'unauthorized' }); res.json({ store }); });
app.put('/api/public/store-branding', requireClientApi, (req,res)=>{
  const current = getStoreById(req.session.clientStoreId, baseUrl(req));
  if(!current) return res.status(404).json({ error:'Loja não encontrada' });
  const payload = {};
  if(typeof req.body?.color === 'string' && /^#[0-9a-fA-F]{6}$/.test(req.body.color)) payload.color = req.body.color;
  if(typeof req.body?.logo === 'string' && req.body.logo.trim()) payload.logo = req.body.logo.trim();
  if(!Object.keys(payload).length) return res.status(400).json({ error:'Nenhuma alteração visual enviada.' });
  const store = updateStore(current.id, payload, baseUrl(req));
  res.json({ ok:true, store });
});
app.get('/api/session/store-config', (req,res)=>{ let store = null; if(req.session?.clientStoreId) store = getStoreById(req.session.clientStoreId, baseUrl(req)); if(!store && req.session?.adminLoggedIn && req.session?.activeStoreId) store = getStoreById(req.session.activeStoreId, baseUrl(req)); if(!store) store = listStores(baseUrl(req))[0] || null; res.json({ store }); });
app.use(['/index.html','/lojas_master.html','/configuracoes.html','/configuracao-cobranca.html','/financeiro.html'], requireAdmin);
app.use(express.static(PUBLIC_DIR, { extensions:['html'] }));
setInterval(() => { runAutomaticChargeReminders({ protocol:'https', get:()=>BASE_URL.replace(/^https?:\/\//,'') }).catch(err => console.error('WhatsApp cobrança automática:', err)); }, 1000 * 60 * 30);
app.listen(PORT, '0.0.0.0', ()=> console.log(`Servidor em http://0.0.0.0:${PORT}`));
