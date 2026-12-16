const { initializeApp, cert, getApps } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore } = require('firebase-admin/firestore');

function getFirebaseAdmin() {
  const projectId = String(process.env.FIREBASE_PROJECT_ID || '').trim();
  const clientEmail = String(process.env.FIREBASE_CLIENT_EMAIL || '').trim();
  const privateKey = String(process.env.FIREBASE_PRIVATE_KEY || '').replace(/\\n/g, '\n');

  if (!projectId || !clientEmail || !privateKey) {
    throw new Error('Konfigurasi Firebase Admin belum lengkap di Environment Variables Vercel.');
  }

  const app = getApps()[0] || initializeApp({
    credential: cert({ projectId, clientEmail, privateKey })
  });

  return {
    auth: getAuth(app),
    db: getFirestore(app)
  };
}

function sendJson(res, status, payload) {
  res.status(status).setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(payload));
}

function normalizeUsername(value) {
  return String(value || '').trim().toLowerCase();
}

function isValidUsername(username) {
  return /^[a-z0-9][a-z0-9._-]{2,39}$/.test(username);
}

function getInternalEmailDomain(projectId) {
  return `${projectId}.firebaseapp.com`;
}

function toInternalEmail(username, projectId) {
  return `${normalizeUsername(username)}@${getInternalEmailDomain(projectId)}`;
}

function getBootstrapAdminEmails() {
  return String(process.env.HADIRGURU_BOOTSTRAP_ADMIN_EMAILS || '')
    .split(',')
    .map(value => value.trim().toLowerCase())
    .filter(Boolean);
}

function getBearerToken(req) {
  const header = String(req.headers.authorization || '');
  if (!header.toLowerCase().startsWith('bearer ')) return '';
  return header.slice(7).trim();
}

function assertAllowedOrigin(req) {
  const configuredOrigin = String(process.env.HADIRGURU_APP_ORIGIN || '').trim();
  const requestOrigin = String(req.headers.origin || '').trim();
  if (configuredOrigin && requestOrigin && requestOrigin !== configuredOrigin) {
    const error = new Error('Origin tidak diizinkan.');
    error.statusCode = 403;
    throw error;
  }
}

async function readStaffProfile(db, uid) {
  const snap = await db.collection('staff_accounts').doc(uid).get();
  return snap.exists ? { uid, ...snap.data() } : null;
}

function publicStaffProfile(profile) {
  if (!profile) return null;
  return {
    uid: profile.uid,
    username: profile.username || '',
    displayName: profile.displayName || '',
    role: profile.role || '',
    status: profile.status || 'aktif',
    createdAt: profile.createdAt || null,
    updatedAt: profile.updatedAt || null
  };
}

async function setRole(auth, uid, role) {
  const userRecord = await auth.getUser(uid);
  const claims = { ...(userRecord.customClaims || {}), role };
  await auth.setCustomUserClaims(uid, claims);
}

async function ensureRole(auth, db, decodedToken) {
  let profile = await readStaffProfile(db, decodedToken.uid);
  const normalizedEmail = String(decodedToken.email || '').toLowerCase();
  const isBootstrapAdmin = getBootstrapAdminEmails().includes(normalizedEmail);

  if (!profile && isBootstrapAdmin) {
    const userRecord = await auth.getUser(decodedToken.uid);
    profile = {
      uid: decodedToken.uid,
      username: normalizedEmail.split('@')[0] || 'admin',
      displayName: userRecord.displayName || 'Administrator',
      role: 'admin',
      status: 'aktif',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    await db.collection('staff_accounts').doc(decodedToken.uid).set(profile, { merge: true });
    await setRole(auth, decodedToken.uid, 'admin');
    return { profile, tokenRefreshRequired: true };
  }

  if (!profile && decodedToken.role === 'admin') {
    profile = {
      uid: decodedToken.uid,
      username: normalizedEmail.split('@')[0] || 'admin',
      displayName: 'Administrator',
      role: 'admin',
      status: 'aktif',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    await db.collection('staff_accounts').doc(decodedToken.uid).set(profile, { merge: true });
  }

  if (!profile || profile.status !== 'aktif') {
    const error = new Error('Akun belum terdaftar atau sedang dinonaktifkan.');
    error.statusCode = 403;
    throw error;
  }

  if (profile.role !== decodedToken.role) {
    await setRole(auth, decodedToken.uid, profile.role);
    return { profile, tokenRefreshRequired: true };
  }

  return { profile, tokenRefreshRequired: false };
}

async function requireVerifiedUser(auth, req) {
  const token = getBearerToken(req);
  if (!token) {
    const error = new Error('Sesi autentikasi tidak ditemukan.');
    error.statusCode = 401;
    throw error;
  }
  return auth.verifyIdToken(token);
}

async function requireAdmin(auth, db, decodedToken) {
  const result = await ensureRole(auth, db, decodedToken);
  if (result.profile.role !== 'admin' || result.profile.status !== 'aktif') {
    const error = new Error('Akses hanya tersedia untuk Admin.');
    error.statusCode = 403;
    throw error;
  }
  return result.profile;
}

function parseBody(req) {
  if (!req.body) return {};
  if (typeof req.body === 'object') return req.body;
  try {
    return JSON.parse(req.body);
  } catch {
    const error = new Error('Format body tidak valid.');
    error.statusCode = 400;
    throw error;
  }
}

function validatePassword(password, required = true) {
  if (!required && !password) return;
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    const error = new Error('Password harus berisi 8 sampai 128 karakter.');
    error.statusCode = 400;
    throw error;
  }
}

async function listPiketAccounts(db) {
  const snap = await db.collection('staff_accounts').get();
  return snap.docs
    .map(doc => ({ uid: doc.id, ...doc.data() }))
    .filter(profile => profile.role === 'piket')
    .sort((a, b) => String(a.username || '').localeCompare(String(b.username || '')))
    .map(publicStaffProfile);
}

async function createPiketAccount(auth, db, body, projectId) {
  const username = normalizeUsername(body.username);
  const displayName = String(body.displayName || '').trim();
  const password = body.password;

  if (!isValidUsername(username)) {
    const error = new Error('Username hanya boleh berisi huruf kecil, angka, titik, garis bawah, atau tanda hubung; panjang 3-40 karakter.');
    error.statusCode = 400;
    throw error;
  }
  if (!displayName || displayName.length > 100) {
    const error = new Error('Nama Guru Piket wajib diisi maksimal 100 karakter.');
    error.statusCode = 400;
    throw error;
  }
  validatePassword(password);

  const email = toInternalEmail(username, projectId);
  const userRecord = await auth.createUser({ email, password, displayName, disabled: false });
  await setRole(auth, userRecord.uid, 'piket');

  const now = new Date().toISOString();
  const profile = {
    uid: userRecord.uid,
    username,
    displayName,
    role: 'piket',
    status: 'aktif',
    createdAt: now,
    updatedAt: now
  };
  await db.collection('staff_accounts').doc(userRecord.uid).set(profile);
  return publicStaffProfile(profile);
}

async function updatePiketAccount(auth, db, body, projectId) {
  const uid = String(body.uid || '').trim();
  if (!uid) {
    const error = new Error('UID akun tidak valid.');
    error.statusCode = 400;
    throw error;
  }

  const profile = await readStaffProfile(db, uid);
  if (!profile || profile.role !== 'piket') {
    const error = new Error('Akun Guru Piket tidak ditemukan.');
    error.statusCode = 404;
    throw error;
  }

  const updates = {};
  const authUpdates = {};
  if (body.username !== undefined) {
    const username = normalizeUsername(body.username);
    if (!isValidUsername(username)) {
      const error = new Error('Username tidak valid.');
      error.statusCode = 400;
      throw error;
    }
    updates.username = username;
    authUpdates.email = toInternalEmail(username, projectId);
  }
  if (body.displayName !== undefined) {
    const displayName = String(body.displayName || '').trim();
    if (!displayName || displayName.length > 100) {
      const error = new Error('Nama Guru Piket wajib diisi maksimal 100 karakter.');
      error.statusCode = 400;
      throw error;
    }
    updates.displayName = displayName;
    authUpdates.displayName = displayName;
  }
  if (body.status !== undefined) {
    if (!['aktif', 'nonaktif'].includes(body.status)) {
      const error = new Error('Status akun tidak valid.');
      error.statusCode = 400;
      throw error;
    }
    updates.status = body.status;
    authUpdates.disabled = body.status !== 'aktif';
  }
  validatePassword(body.password, false);
  if (body.password) authUpdates.password = body.password;

  if (Object.keys(authUpdates).length > 0) {
    await auth.updateUser(uid, authUpdates);
  }
  const updatedProfile = {
    ...profile,
    ...updates,
    updatedAt: new Date().toISOString()
  };
  await db.collection('staff_accounts').doc(uid).set(updatedProfile, { merge: true });
  return publicStaffProfile(updatedProfile);
}

async function deletePiketAccount(auth, db, uid) {
  const profile = await readStaffProfile(db, uid);
  if (!profile || profile.role !== 'piket') {
    const error = new Error('Akun Guru Piket tidak ditemukan.');
    error.statusCode = 404;
    throw error;
  }
  await auth.deleteUser(uid);
  await db.collection('staff_accounts').doc(uid).delete();
}

const AUTH_ERROR_RESPONSES = {
  'auth/email-already-exists': { status: 409, message: 'Username tersebut sudah digunakan.' },
  'auth/uid-already-exists': { status: 409, message: 'Akun tersebut sudah ada.' },
  'auth/invalid-password': { status: 400, message: 'Password harus berisi minimal 8 karakter.' },
  'auth/invalid-email': { status: 400, message: 'Username tidak valid.' },
  'auth/user-not-found': { status: 404, message: 'Akun Guru Piket tidak ditemukan.' },
  'auth/user-disabled': { status: 403, message: 'Akun Guru Piket sedang dinonaktifkan.' },
  'auth/id-token-expired': { status: 401, message: 'Sesi login sudah kedaluwarsa. Silakan login kembali.' },
  'auth/id-token-revoked': { status: 401, message: 'Sesi login sudah tidak berlaku. Silakan login kembali.' },
  'auth/argument-error': { status: 401, message: 'Sesi login tidak valid. Silakan login kembali.' },
  'auth/insufficient-permission': { status: 403, message: 'Akses tidak diizinkan.' }
};

module.exports = async function handler(req, res) {
  try {
    assertAllowedOrigin(req);
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    if (!['GET', 'POST'].includes(req.method)) {
      sendJson(res, 405, { error: 'Method tidak diizinkan.' });
      return;
    }

    const { auth, db } = getFirebaseAdmin();
    const decodedToken = await requireVerifiedUser(auth, req);
    const ensured = await ensureRole(auth, db, decodedToken);
    const body = parseBody(req);
    const action = String(req.method === 'GET' ? (req.query?.action || 'list') : (body.action || '')).trim();

    if (action === 'ensure-role') {
      sendJson(res, 200, {
        ok: true,
        role: ensured.profile.role,
        profile: publicStaffProfile(ensured.profile),
        tokenRefreshRequired: ensured.tokenRefreshRequired
      });
      return;
    }

    await requireAdmin(auth, db, decodedToken);

    if (action === 'list') {
      sendJson(res, 200, { ok: true, accounts: await listPiketAccounts(db) });
      return;
    }
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Aksi perubahan harus menggunakan POST.' });
      return;
    }

    switch (action) {
      case 'create':
        sendJson(res, 201, { ok: true, account: await createPiketAccount(auth, db, body, process.env.FIREBASE_PROJECT_ID) });
        return;
      case 'update':
        sendJson(res, 200, { ok: true, account: await updatePiketAccount(auth, db, body, process.env.FIREBASE_PROJECT_ID) });
        return;
      case 'delete':
        await deletePiketAccount(auth, db, String(body.uid || '').trim());
        sendJson(res, 200, { ok: true });
        return;
      default:
        sendJson(res, 400, { error: 'Aksi API tidak dikenali.' });
    }
  } catch (error) {
    const mappedAuthError = AUTH_ERROR_RESPONSES[error?.code];
    const status = Number(error?.statusCode) || mappedAuthError?.status || 500;
    const publicMessage = mappedAuthError?.message
      || (status >= 500 ? 'Terjadi kesalahan server. Coba lagi beberapa saat.' : (error?.message || 'Permintaan tidak dapat diproses.'));
    console.error('Piket account API error:', error?.code || error?.message || error);
    sendJson(res, status, {
      error: publicMessage
    });
  }
};
