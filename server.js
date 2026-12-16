import express from 'express';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { createClient } from '@supabase/supabase-js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const staticDir = path.join(__dirname, 'sophie-website');
const assetsImagesDir = path.join(__dirname, 'src', 'assets', 'images');

const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim();
const SUPABASE_SERVICE_ROLE_KEY = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
const ENV_ADMIN_PASSCODE = (process.env.ADMIN_PASSCODE || '').trim();
const SESSION_SECRET = (process.env.SESSION_SECRET || '').trim() || crypto.randomBytes(32).toString('hex');

const hasSupabase = Boolean(SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY);
const supabase = hasSupabase
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false },
    })
  : null;

const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const revokedTokens = new Set();

const DEFAULT_CONTENTS = {
  brand_name: 'Safari with Sophie',
  hero_headline: 'Karibu. See Kenya with Sophie.',
  hero_subtitle: '',
  hero_primary_cta: 'Plan my trip',
  hero_secondary_cta: 'Browse tours',
  tours_heading: 'Pick your kind of adventure',
  gallery_heading: 'Moments from the trail',
  gallery_subtitle: "Recent mornings across Kenya's parks, reserves, and coast.",
  plan_heading: 'Build your trip, then send it to Sophie',
  contact_heading: 'Talk to Sophie',
  contact_subtitle: 'Ask about dates, routes or prices.',
};

const DEFAULT_CONTACTS = {
  whatsapp: '',
  email: '',
  phone_display: '',
  phone_labels: [],
  location: 'Nairobi, Kenya',
  hours: 'Daily, 7:00 AM - 8:00 PM EAT',
};

const DEFAULT_TOURS = [
  {
    id: 'tour-mara',
    name: 'Maasai Mara safari',
    category: 'Wildlife',
    duration: '3 to 4 days',
    description: 'Big cats on open plains. The wildebeest migration usually passes between July and October.',
    color_top: '#f7a23b',
    color_bottom: '#8a3b1f',
    sort_order: 1,
  },
  {
    id: 'tour-amboseli',
    name: 'Amboseli elephants',
    category: 'Wildlife',
    duration: '2 to 3 days',
    description: 'Large elephant herds, with Kilimanjaro behind them on a clear morning.',
    color_top: '#8fb8e8',
    color_bottom: '#4a5a3a',
    sort_order: 2,
  },
  {
    id: 'tour-nairobi',
    name: 'Nairobi in a day',
    category: 'City and culture',
    duration: '1 day',
    description: 'Nairobi National Park, the Giraffe Centre and a local lunch.',
    color_top: '#b9a6e0',
    color_bottom: '#3d3566',
    sort_order: 3,
  },
  {
    id: 'tour-diani',
    name: 'Diani beach escape',
    category: 'Coast',
    duration: '3 to 5 days',
    description: 'White sand, dhow sailing and Swahili cooking on the south coast.',
    color_top: '#7fe0dc',
    color_bottom: '#0f6f86',
    sort_order: 4,
  },
  {
    id: 'tour-nakuru',
    name: 'Lake Nakuru and rhinos',
    category: 'Wildlife',
    duration: '1 to 2 days',
    description: 'A Rift Valley park known for rhinos and abundant birdlife.',
    color_top: '#f4a6b8',
    color_bottom: '#2f5d6b',
    sort_order: 5,
  },
  {
    id: 'tour-hellsgate',
    name: "Hell's Gate on two wheels",
    category: 'Active',
    duration: '1 day',
    description: 'Cycle among zebra and walk the gorges near Lake Naivasha.',
    color_top: '#ffd27a',
    color_bottom: '#a2452a',
    sort_order: 6,
  },
];

const DEFAULT_GALLERY = [
  {
    id: 'gal-mara',
    title: 'Golden hour lions',
    location: 'Maasai Mara',
    caption: 'Early morning pride resting beneath an acacia on the open savanna.',
    image_url: '/assets/images/gallery_mara_lions_1797412857732.jpg',
    sort_order: 1,
  },
  {
    id: 'gal-amboseli',
    title: 'Elephants beneath Kilimanjaro',
    location: 'Amboseli National Park',
    caption: 'Clear morning views of the mountain as herds cross the dusty plains.',
    image_url: '/assets/images/gallery_amboseli_elephants_1797412856259.jpg',
    sort_order: 2,
  },
  {
    id: 'gal-diani',
    title: 'Afternoon dhow sail',
    location: 'Diani Beach',
    caption: 'Calm turquoise water and coastal trade winds along the south coast.',
    image_url: '/assets/images/gallery_diani_dhow_1797412856365.jpg',
    sort_order: 3,
  },
];

const memoryStore = {
  contents: { ...DEFAULT_CONTENTS },
  contacts: { ...DEFAULT_CONTACTS },
  socialLinks: [],
  gallery: DEFAULT_GALLERY.map((g) => ({ ...g })),
  tours: DEFAULT_TOURS.map((t) => ({ ...t })),
  adminPasscodeHash: null,
  media: new Map(),
};

app.use(express.json({ limit: '6mb' }));
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

app.use('/assets/images', express.static(assetsImagesDir));
app.use(express.static(staticDir));

function hashPasscode(passcode) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(passcode, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasscodeHash(passcode, stored) {
  if (!stored || typeof stored !== 'string' || !stored.includes(':')) return false;
  const [salt, expectedHex] = stored.split(':');
  if (!salt || !expectedHex) return false;
  try {
    const derived = crypto.scryptSync(passcode, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function verifyPlainPasscode(input, target) {
  const a = crypto.createHash('sha256').update(String(input)).digest();
  const b = crypto.createHash('sha256').update(String(target)).digest();
  return crypto.timingSafeEqual(a, b);
}

function signToken() {
  const payload = {
    role: 'admin',
    iat: Date.now(),
    exp: Date.now() + TOKEN_TTL_MS,
    jti: crypto.randomUUID(),
  };
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(authHeader) {
  if (!authHeader || typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload || payload.role !== 'admin' || typeof payload.exp !== 'number') return null;
    if (payload.exp <= Date.now()) return null;
    if (revokedTokens.has(payload.jti)) return null;
    return payload;
  } catch {
    return null;
  }
}

function requireAdmin(req, res, next) {
  const payload = verifyToken(req.headers.authorization);
  if (!payload) {
    return res.status(401).json({ error: 'Admin sign-in required.' });
  }
  req.adminSession = payload;
  next();
}

function cleanStr(val, maxLen, required = false) {
  if (val === undefined || val === null) {
    if (required) return { error: 'Missing required text field.' };
    return { value: '' };
  }
  if (typeof val !== 'string') return { error: 'Invalid text value.' };
  const trimmed = val.trim();
  if (required && !trimmed) return { error: 'Required field cannot be empty.' };
  if (trimmed.length > maxLen) return { error: `Text exceeds maximum length of ${maxLen}.` };
  return { value: trimmed };
}

function validateUrl(val, allowLocalAsset = false) {
  if (typeof val !== 'string') return { error: 'URL must be text.' };
  const trimmed = val.trim();
  if (!trimmed || trimmed.length > 500) return { error: 'URL is required (max 500 chars).' };
  if (allowLocalAsset && /^\/(assets\/images|api\/media)\/[a-zA-Z0-9._-]+$/.test(trimmed)) {
    return { value: trimmed };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { error: 'Only http:// and https:// URLs are allowed.' };
    }
    return { value: parsed.toString() };
  } catch {
    return { error: 'Please enter a valid http:// or https:// URL.' };
  }
}

function validateColor(val, fallback) {
  if (typeof val !== 'string') return fallback;
  const trimmed = val.trim();
  return /^#[0-9a-fA-F]{6}$/.test(trimmed) ? trimmed : fallback;
}

function validateWhatsApp(val) {
  if (val === undefined || val === null) return { value: '' };
  if (typeof val !== 'string') return { error: 'Invalid WhatsApp number.' };
  const digits = val.replace(/[\s+()-]/g, '');
  if (!digits) return { value: '' };
  if (!/^\d{6,20}$/.test(digits)) {
    return { error: 'WhatsApp must contain 6 to 20 digits in international format.' };
  }
  return { value: digits };
}

function validateEmail(val) {
  if (val === undefined || val === null) return { value: '' };
  if (typeof val !== 'string') return { error: 'Invalid email address.' };
  const trimmed = val.trim();
  if (!trimmed) return { value: '' };
  if (trimmed.length > 160 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    return { error: 'Please enter a valid email address.' };
  }
  return { value: trimmed };
}

function isMissingTableError(error) {
  if (!error) return false;
  const code = error.code || '';
  const msg = String(error.message || '');
  return code === '42P01' || code === 'PGRST205' || msg.includes('Could not find the table');
}

function handleStorageError(res, error, fallbackMessage) {
  console.error('[Server] Storage operation failed:', error?.message || error);
  if (isMissingTableError(error)) {
    return res.status(503).json({
      error: 'Supabase tables are not created yet. Run supabase/schema.sql in your Supabase SQL Editor.',
    });
  }
  return res.status(500).json({ error: fallbackMessage });
}

async function getStoredPasscodeHash() {
  if (supabase) {
    const { data, error } = await supabase
      .from('admin_config')
      .select('passcode_hash')
      .eq('id', 1)
      .maybeSingle();
    if (error) {
      if (isMissingTableError(error)) return memoryStore.adminPasscodeHash;
      throw error;
    }
    return data?.passcode_hash || null;
  }
  return memoryStore.adminPasscodeHash;
}

async function saveStoredPasscodeHash(hash) {
  if (supabase) {
    const { error } = await supabase
      .from('admin_config')
      .upsert({ id: 1, passcode_hash: hash, updated_at: new Date().toISOString() }, { onConflict: 'id' });
    if (error) throw error;
    return;
  }
  memoryStore.adminPasscodeHash = hash;
}

function detectImageMagic(buf, mimeType) {
  if (buf.length < 12) return false;
  if (mimeType === 'image/jpeg') return buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  if (mimeType === 'image/png') {
    return buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
  }
  if (mimeType === 'image/gif') {
    return buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38;
  }
  if (mimeType === 'image/webp') {
    return (
      buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buf.subarray(8, 12).toString('ascii') === 'WEBP'
    );
  }
  return false;
}

// Public media endpoint for local preview uploads when Supabase Storage is not yet configured
app.get('/api/media/:id', (req, res) => {
  const id = req.params.id;
  if (!/^[a-zA-Z0-9._-]+$/.test(id)) return res.status(400).end();
  const entry = memoryStore.media.get(id);
  if (!entry) return res.status(404).end();
  res.setHeader('Content-Type', entry.mimeType);
  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.send(entry.buffer);
});

// Public site data
app.get('/api/site', async (_req, res) => {
  if (!supabase) {
    return res.json({
      contents: memoryStore.contents,
      contacts: memoryStore.contacts,
      socialLinks: memoryStore.socialLinks,
      gallery: memoryStore.gallery,
      tours: memoryStore.tours,
    });
  }

  try {
    const [contentsRes, contactsRes, socialRes, galleryRes, toursRes] = await Promise.all([
      supabase.from('site_contents').select('*').eq('id', 1).maybeSingle(),
      supabase.from('contact_info').select('*').eq('id', 1).maybeSingle(),
      supabase.from('social_links').select('*').order('sort_order', { ascending: true }).order('created_at', { ascending: true }),
      supabase.from('gallery_items').select('*').order('sort_order', { ascending: true }).order('created_at', { ascending: false }),
      supabase.from('tours').select('*').order('sort_order', { ascending: true }).order('created_at', { ascending: true }),
    ]);

    const firstError =
      contentsRes.error || contactsRes.error || socialRes.error || galleryRes.error || toursRes.error;
    if (firstError) {
      if (isMissingTableError(firstError)) {
        return res.json({
          contents: memoryStore.contents,
          contacts: memoryStore.contacts,
          socialLinks: memoryStore.socialLinks,
          gallery: memoryStore.gallery,
          tours: memoryStore.tours,
        });
      }
      throw firstError;
    }

    const normalizedContacts = normalizeContactsRow(contactsRes.data || DEFAULT_CONTACTS);
    const rawContents = contentsRes.data || DEFAULT_CONTENTS;
    const oldIntro =
      'Tell Sophie what you dream of seeing and she will help you plan it. You talk to your guide directly, from the first question to the last game drive.';
    const normalizedContents =
      rawContents.hero_subtitle === oldIntro ? { ...rawContents, hero_subtitle: '' } : rawContents;

    return res.json({
      contents: normalizedContents,
      contacts: normalizedContacts,
      socialLinks: socialRes.data || [],
      gallery: galleryRes.data || [],
      tours: toursRes.data && toursRes.data.length > 0 ? toursRes.data : DEFAULT_TOURS,
    });
  } catch (error) {
    console.error('[Server] Failed loading site data:', error?.message || error);
    return res.status(500).json({ error: 'Unable to load site data.' });
  }
});

// Admin auth status
app.get('/api/admin/status', async (req, res) => {
  try {
    const storedHash = ENV_ADMIN_PASSCODE ? null : await getStoredPasscodeHash();
    const needsSetup = !ENV_ADMIN_PASSCODE && !storedHash;
    const authenticated = Boolean(verifyToken(req.headers.authorization));
    return res.json({
      needsSetup,
      authenticated,
      supabaseConfigured: hasSupabase,
    });
  } catch (error) {
    return handleStorageError(res, error, 'Unable to check admin status.');
  }
});

// One-time first-run passcode setup when ADMIN_PASSCODE env var is not configured
app.post('/api/admin/setup', async (req, res) => {
  if (ENV_ADMIN_PASSCODE) {
    return res.status(409).json({ error: 'Admin passcode is managed by environment configuration.' });
  }
  const passcodeCheck = cleanStr(req.body?.passcode, 128, true);
  if (passcodeCheck.error) return res.status(400).json({ error: passcodeCheck.error });
  if (passcodeCheck.value.length < 8) {
    return res.status(400).json({ error: 'Passcode must be at least 8 characters.' });
  }

  try {
    const existing = await getStoredPasscodeHash();
    if (existing) {
      return res.status(409).json({ error: 'Admin passcode is already configured.' });
    }
    const hash = hashPasscode(passcodeCheck.value);
    await saveStoredPasscodeHash(hash);
    const token = signToken();
    return res.status(201).json({ token });
  } catch (error) {
    return handleStorageError(res, error, 'Unable to save admin passcode.');
  }
});

// Admin login
app.post('/api/admin/login', async (req, res) => {
  const passcodeCheck = cleanStr(req.body?.passcode, 128, true);
  if (passcodeCheck.error) return res.status(400).json({ error: 'Passcode is required.' });

  try {
    let valid = false;
    if (ENV_ADMIN_PASSCODE) {
      valid = verifyPlainPasscode(passcodeCheck.value, ENV_ADMIN_PASSCODE);
    } else {
      const storedHash = await getStoredPasscodeHash();
      if (!storedHash) {
        return res.status(409).json({ error: 'Admin passcode is not set up yet.' });
      }
      valid = verifyPasscodeHash(passcodeCheck.value, storedHash);
    }

    if (!valid) {
      return res.status(401).json({ error: 'Incorrect passcode.' });
    }

    const token = signToken();
    return res.json({ token });
  } catch (error) {
    return handleStorageError(res, error, 'Unable to verify passcode.');
  }
});

app.post('/api/admin/logout', requireAdmin, (req, res) => {
  revokedTokens.add(req.adminSession.jti);
  res.json({ ok: true });
});

// Update site contents
app.put('/api/admin/contents', requireAdmin, async (req, res) => {
  const b = req.body || {};
  const fields = {
    brand_name: cleanStr(b.brand_name, 80, true),
    hero_headline: cleanStr(b.hero_headline, 160, true),
    hero_subtitle: cleanStr(b.hero_subtitle, 500, false),
    hero_primary_cta: cleanStr(b.hero_primary_cta, 40, true),
    hero_secondary_cta: cleanStr(b.hero_secondary_cta, 40, true),
    tours_heading: cleanStr(b.tours_heading, 120, true),
    gallery_heading: cleanStr(b.gallery_heading, 120, true),
    gallery_subtitle: cleanStr(b.gallery_subtitle, 280, false),
    plan_heading: cleanStr(b.plan_heading, 140, true),
    contact_heading: cleanStr(b.contact_heading, 120, true),
    contact_subtitle: cleanStr(b.contact_subtitle, 280, false),
  };

  for (const [key, result] of Object.entries(fields)) {
    if (result.error) return res.status(400).json({ error: `${key}: ${result.error}` });
  }

  const payload = Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, v.value]));
  payload.updated_at = new Date().toISOString();

  if (!supabase) {
    memoryStore.contents = { ...memoryStore.contents, ...payload };
    return res.json(memoryStore.contents);
  }

  try {
    const { data, error } = await supabase
      .from('site_contents')
      .upsert({ id: 1, ...payload }, { onConflict: 'id' })
      .select()
      .single();
    if (error) return handleStorageError(res, error, 'Failed to update site contents.');
    return res.json(data);
  } catch (error) {
    return handleStorageError(res, error, 'Failed to update site contents.');
  }
});

function normalizeContactsRow(row) {
  const base = { ...DEFAULT_CONTACTS, ...(row || {}) };
  let labels = [];
  if (Array.isArray(base.phone_labels) && base.phone_labels.length > 0) {
    labels = base.phone_labels
      .filter((x) => typeof x === 'string')
      .map((x) => x.trim())
      .filter(Boolean);
  } else if (typeof base.phone_display === 'string' && base.phone_display.trim()) {
    labels = base.phone_display
      .split(/\s*[·\n]\s*/)
      .map((x) => x.trim())
      .filter(Boolean);
  }
  return {
    ...base,
    phone_labels: labels,
    phone_display: labels.join(' · '),
  };
}

function validatePhoneLabels(rawLabels, fallbackDisplay) {
  let candidates = [];
  if (Array.isArray(rawLabels)) {
    if (rawLabels.length > 10) {
      return { error: 'You can add up to 10 display phone labels.' };
    }
    for (const item of rawLabels) {
      if (typeof item !== 'string') {
        return { error: 'Each display phone label must be text.' };
      }
      const trimmed = item.trim();
      if (!trimmed) continue;
      if (trimmed.length > 60) {
        return { error: 'Each display phone label must be 60 characters or fewer.' };
      }
      candidates.push(trimmed);
    }
  } else if (typeof fallbackDisplay === 'string' && fallbackDisplay.trim()) {
    const trimmed = fallbackDisplay.trim();
    if (trimmed.length > 60) {
      return { error: 'Display phone label must be 60 characters or fewer.' };
    }
    candidates = [trimmed];
  }
  return { value: candidates };
}

function isMissingColumnError(error, colName) {
  if (!error) return false;
  const code = error.code || '';
  const msg = String(error.message || '');
  return (code === '42703' || code === 'PGRST204') && msg.includes(colName);
}

// Update contacts
app.put('/api/admin/contacts', requireAdmin, async (req, res) => {
  const b = req.body || {};
  const whatsapp = validateWhatsApp(b.whatsapp);
  const email = validateEmail(b.email);
  const phoneLabelsCheck = validatePhoneLabels(b.phone_labels, b.phone_display);
  const location = cleanStr(b.location, 120, false);
  const hours = cleanStr(b.hours, 120, false);

  for (const r of [whatsapp, email, phoneLabelsCheck, location, hours]) {
    if (r.error) return res.status(400).json({ error: r.error });
  }

  const phoneLabels = phoneLabelsCheck.value;
  const payload = {
    whatsapp: whatsapp.value,
    email: email.value,
    phone_display: phoneLabels.join(' · '),
    phone_labels: phoneLabels,
    location: location.value,
    hours: hours.value,
    updated_at: new Date().toISOString(),
  };

  if (!supabase) {
    memoryStore.contacts = { ...memoryStore.contacts, ...payload };
    return res.json(normalizeContactsRow(memoryStore.contacts));
  }

  try {
    let { data, error } = await supabase
      .from('contact_info')
      .upsert({ id: 1, ...payload }, { onConflict: 'id' })
      .select()
      .single();

    if (error && isMissingColumnError(error, 'phone_labels')) {
      const { phone_labels: _omit, ...legacyPayload } = payload;
      const retry = await supabase
        .from('contact_info')
        .upsert({ id: 1, ...legacyPayload }, { onConflict: 'id' })
        .select()
        .single();
      data = retry.data;
      error = retry.error;
    }

    if (error) return handleStorageError(res, error, 'Failed to update contact info.');
    return res.json(normalizeContactsRow(data));
  } catch (error) {
    return handleStorageError(res, error, 'Failed to update contact info.');
  }
});

// Social media links CRUD
app.post('/api/admin/social', requireAdmin, async (req, res) => {
  const b = req.body || {};
  const platform = cleanStr(b.platform, 40, true);
  const label = cleanStr(b.label, 80, true);
  const url = validateUrl(b.url, false);
  const sort_order = Number.isFinite(Number(b.sort_order)) ? Math.trunc(Number(b.sort_order)) : 0;

  for (const r of [platform, label, url]) {
    if (r.error) return res.status(400).json({ error: r.error });
  }

  const row = { platform: platform.value, label: label.value, url: url.value, sort_order };

  if (!supabase) {
    const created = { id: crypto.randomUUID(), ...row, created_at: new Date().toISOString() };
    memoryStore.socialLinks.push(created);
    return res.status(201).json(created);
  }

  try {
    const { data, error } = await supabase.from('social_links').insert(row).select().single();
    if (error) return handleStorageError(res, error, 'Failed to add social media link.');
    return res.status(201).json(data);
  } catch (error) {
    return handleStorageError(res, error, 'Failed to add social media link.');
  }
});

app.put('/api/admin/social/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  if (!id || id.length > 80) return res.status(400).json({ error: 'Invalid link ID.' });

  const b = req.body || {};
  const platform = cleanStr(b.platform, 40, true);
  const label = cleanStr(b.label, 80, true);
  const url = validateUrl(b.url, false);
  const sort_order = Number.isFinite(Number(b.sort_order)) ? Math.trunc(Number(b.sort_order)) : 0;

  for (const r of [platform, label, url]) {
    if (r.error) return res.status(400).json({ error: r.error });
  }

  const row = { platform: platform.value, label: label.value, url: url.value, sort_order };

  if (!supabase) {
    const idx = memoryStore.socialLinks.findIndex((s) => s.id === id);
    if (idx === -1) return res.status(404).json({ error: 'Social link not found.' });
    memoryStore.socialLinks[idx] = { ...memoryStore.socialLinks[idx], ...row };
    return res.json(memoryStore.socialLinks[idx]);
  }

  try {
    const { data, error } = await supabase.from('social_links').update(row).eq('id', id).select().single();
    if (error) return handleStorageError(res, error, 'Failed to update social link.');
    return res.json(data);
  } catch (error) {
    return handleStorageError(res, error, 'Failed to update social link.');
  }
});

app.delete('/api/admin/social/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  if (!id || id.length > 80) return res.status(400).json({ error: 'Invalid link ID.' });

  if (!supabase) {
    memoryStore.socialLinks = memoryStore.socialLinks.filter((s) => s.id !== id);
    return res.json({ ok: true });
  }

  try {
    const { error } = await supabase.from('social_links').delete().eq('id', id);
    if (error) return handleStorageError(res, error, 'Failed to delete social link.');
    return res.json({ ok: true });
  } catch (error) {
    return handleStorageError(res, error, 'Failed to delete social link.');
  }
});

// Upload gallery photo (to Supabase Storage when configured, else local media map)
app.post('/api/admin/upload', requireAdmin, async (req, res) => {
  const { filename, mimeType, dataBase64 } = req.body || {};
  const allowedMimes = {
    'image/jpeg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
    'image/gif': 'gif',
  };
  const ext = allowedMimes[mimeType];
  if (!ext) {
    return res.status(400).json({ error: 'Only JPEG, PNG, WebP, or GIF images are supported.' });
  }
  if (typeof dataBase64 !== 'string' || !dataBase64) {
    return res.status(400).json({ error: 'Image data is required.' });
  }

  const buf = Buffer.from(dataBase64, 'base64');
  if (buf.length === 0 || buf.length > 4 * 1024 * 1024) {
    return res.status(400).json({ error: 'Image must be smaller than 4 MB.' });
  }
  if (!detectImageMagic(buf, mimeType)) {
    return res.status(400).json({ error: 'File contents do not match a valid image format.' });
  }

  const safeBase = String(filename || 'photo')
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .slice(0, 40);
  const objectName = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}-${safeBase}.${ext}`;

  if (supabase) {
    try {
      const { error: uploadErr } = await supabase.storage
        .from('gallery')
        .upload(objectName, buf, { contentType: mimeType, upsert: false });
      if (uploadErr) {
        return handleStorageError(res, uploadErr, 'Failed to upload image to Supabase Storage.');
      }
      const { data: pub } = supabase.storage.from('gallery').getPublicUrl(objectName);
      return res.status(201).json({ url: pub.publicUrl });
    } catch (error) {
      return handleStorageError(res, error, 'Failed to upload image.');
    }
  }

  memoryStore.media.set(objectName, { mimeType, buffer: buf });
  return res.status(201).json({ url: `/api/media/${objectName}` });
});

// Gallery items CRUD
app.post('/api/admin/gallery', requireAdmin, async (req, res) => {
  const b = req.body || {};
  const title = cleanStr(b.title, 120, true);
  const location = cleanStr(b.location, 100, false);
  const caption = cleanStr(b.caption, 400, false);
  const image_url = validateUrl(b.image_url, true);
  const sort_order = Number.isFinite(Number(b.sort_order)) ? Math.trunc(Number(b.sort_order)) : 0;

  for (const r of [title, location, caption, image_url]) {
    if (r.error) return res.status(400).json({ error: r.error });
  }

  const row = {
    title: title.value,
    location: location.value,
    caption: caption.value,
    image_url: image_url.value,
    sort_order,
  };

  if (!supabase) {
    const created = { id: crypto.randomUUID(), ...row, created_at: new Date().toISOString() };
    memoryStore.gallery.unshift(created);
    return res.status(201).json(created);
  }

  try {
    const { data, error } = await supabase.from('gallery_items').insert(row).select().single();
    if (error) return handleStorageError(res, error, 'Failed to add gallery item.');
    return res.status(201).json(data);
  } catch (error) {
    return handleStorageError(res, error, 'Failed to add gallery item.');
  }
});

app.put('/api/admin/gallery/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  if (!id || id.length > 80) return res.status(400).json({ error: 'Invalid gallery ID.' });

  const b = req.body || {};
  const title = cleanStr(b.title, 120, true);
  const location = cleanStr(b.location, 100, false);
  const caption = cleanStr(b.caption, 400, false);
  const image_url = validateUrl(b.image_url, true);
  const sort_order = Number.isFinite(Number(b.sort_order)) ? Math.trunc(Number(b.sort_order)) : 0;

  for (const r of [title, location, caption, image_url]) {
    if (r.error) return res.status(400).json({ error: r.error });
  }

  const row = {
    title: title.value,
    location: location.value,
    caption: caption.value,
    image_url: image_url.value,
    sort_order,
  };

  if (!supabase) {
    const idx = memoryStore.gallery.findIndex((g) => g.id === id);
    if (idx === -1) return res.status(404).json({ error: 'Gallery item not found.' });
    memoryStore.gallery[idx] = { ...memoryStore.gallery[idx], ...row };
    return res.json(memoryStore.gallery[idx]);
  }

  try {
    const { data, error } = await supabase.from('gallery_items').update(row).eq('id', id).select().single();
    if (error) return handleStorageError(res, error, 'Failed to update gallery item.');
    return res.json(data);
  } catch (error) {
    return handleStorageError(res, error, 'Failed to update gallery item.');
  }
});

app.delete('/api/admin/gallery/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  if (!id || id.length > 80) return res.status(400).json({ error: 'Invalid gallery ID.' });

  if (!supabase) {
    memoryStore.gallery = memoryStore.gallery.filter((g) => g.id !== id);
    return res.json({ ok: true });
  }

  try {
    const { error } = await supabase.from('gallery_items').delete().eq('id', id);
    if (error) return handleStorageError(res, error, 'Failed to delete gallery item.');
    return res.json({ ok: true });
  } catch (error) {
    return handleStorageError(res, error, 'Failed to delete gallery item.');
  }
});

// Tours CRUD
app.post('/api/admin/tours', requireAdmin, async (req, res) => {
  const b = req.body || {};
  const name = cleanStr(b.name, 100, true);
  const category = cleanStr(b.category, 60, true);
  const duration = cleanStr(b.duration, 40, true);
  const description = cleanStr(b.description, 400, true);
  const color_top = validateColor(b.color_top, '#f7a23b');
  const color_bottom = validateColor(b.color_bottom, '#8a3b1f');
  const sort_order = Number.isFinite(Number(b.sort_order)) ? Math.trunc(Number(b.sort_order)) : 0;

  for (const r of [name, category, duration, description]) {
    if (r.error) return res.status(400).json({ error: r.error });
  }

  const row = {
    name: name.value,
    category: category.value,
    duration: duration.value,
    description: description.value,
    color_top,
    color_bottom,
    sort_order,
  };

  if (!supabase) {
    const created = { id: crypto.randomUUID(), ...row, created_at: new Date().toISOString() };
    memoryStore.tours.push(created);
    return res.status(201).json(created);
  }

  try {
    const { data, error } = await supabase.from('tours').insert(row).select().single();
    if (error) return handleStorageError(res, error, 'Failed to add tour.');
    return res.status(201).json(data);
  } catch (error) {
    return handleStorageError(res, error, 'Failed to add tour.');
  }
});

app.put('/api/admin/tours/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  if (!id || id.length > 80) return res.status(400).json({ error: 'Invalid tour ID.' });

  const b = req.body || {};
  const name = cleanStr(b.name, 100, true);
  const category = cleanStr(b.category, 60, true);
  const duration = cleanStr(b.duration, 40, true);
  const description = cleanStr(b.description, 400, true);
  const color_top = validateColor(b.color_top, '#f7a23b');
  const color_bottom = validateColor(b.color_bottom, '#8a3b1f');
  const sort_order = Number.isFinite(Number(b.sort_order)) ? Math.trunc(Number(b.sort_order)) : 0;

  for (const r of [name, category, duration, description]) {
    if (r.error) return res.status(400).json({ error: r.error });
  }

  const row = {
    name: name.value,
    category: category.value,
    duration: duration.value,
    description: description.value,
    color_top,
    color_bottom,
    sort_order,
  };

  if (!supabase) {
    const idx = memoryStore.tours.findIndex((t) => t.id === id);
    if (idx === -1) return res.status(404).json({ error: 'Tour not found.' });
    memoryStore.tours[idx] = { ...memoryStore.tours[idx], ...row };
    return res.json(memoryStore.tours[idx]);
  }

  try {
    const { data, error } = await supabase.from('tours').update(row).eq('id', id).select().single();
    if (error) return handleStorageError(res, error, 'Failed to update tour.');
    return res.json(data);
  } catch (error) {
    return handleStorageError(res, error, 'Failed to update tour.');
  }
});

app.delete('/api/admin/tours/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  if (!id || id.length > 80) return res.status(400).json({ error: 'Invalid tour ID.' });

  if (!supabase) {
    memoryStore.tours = memoryStore.tours.filter((t) => t.id !== id);
    return res.json({ ok: true });
  }

  try {
    const { error } = await supabase.from('tours').delete().eq('id', id);
    if (error) return handleStorageError(res, error, 'Failed to delete tour.');
    return res.json({ ok: true });
  } catch (error) {
    return handleStorageError(res, error, 'Failed to delete tour.');
  }
});

// Admin Portal route
app.get('/admin', (_req, res) => {
  res.sendFile(path.join(staticDir, 'admin.html'));
});

app.use((_req, res) => {
  res.sendFile(path.join(staticDir, 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server listening on http://0.0.0.0:${PORT}`);
});
