import { initializeApp, getApps, cert } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore, FieldValue } from 'firebase-admin/firestore';
import { randomUUID } from 'node:crypto';

const PROJECT = 'castelhano-log';
const DOMAIN = 'login.castelhano.invalid';

const fail = (status, message) => {
  throw Object.assign(new Error(message), {
    status,
    publicMessage: message
  });
};

const strong = p =>
  typeof p === 'string' &&
  p.length >= 6 &&
  p.length <= 8 &&
  !/[^0-9!@#$%&*?_]/.test(p) &&
  (p.match(/[^0-9]/g) || []).length <= 1;

const seconds = () => Math.floor(Date.now() / 1000);

function service() {
  if (!getApps().length) {
    const raw = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON || 'null'
    );

    if (!raw || raw.project_id !== PROJECT) {
      fail(503, 'API administrativa não configurada para CASTELHANO LOG.');
    }

    initializeApp({
      credential: cert(raw),
      projectId: PROJECT
    });
  }

  return {
    auth: getAuth(),
    db: getFirestore()
  };
}

function matching(p, t) {
  return p?.managed === true &&
    p.authEmail === t.email &&
    (
      p.authEmail.endsWith('@' + DOMAIN) ||
      t.email_verified === true
    ) &&
    p.active === true &&
    t.auth_time >= (p.validAfter || 0);
}

function requireMaster(p, t) {
  if (
    p?.role !== 'MASTER' ||
    p.active !== true ||
    t.email_verified !== true
  ) {
    fail(403, 'Operação exclusiva do MASTER ativo com e-mail confirmado.');
  }

  if (
    !Number.isFinite(t.auth_time) ||
    seconds() - t.auth_time > 900
  ) {
    throw Object.assign(
      new Error('Confirme sua senha MASTER para continuar.'),
      {
        status: 403,
        publicMessage: 'Confirme sua senha MASTER para continuar.',
        publicCode: 'MASTER_REAUTH_REQUIRED'
      }
    );
  }
}

const usernameOf = s =>
  typeof s === 'string' ? s.trim().toLowerCase() : '';

const usernameOK = s =>
  /^[a-z0-9][a-z0-9._-]{2,48}[a-z0-9]$/.test(s) &&
  !s.includes('..');

function goodName(s) {
  return typeof s === 'string' &&
    s.trim().length > 0 &&
    s.trim().length <= 100;
}

async function begin(db, ref, actor, kind) {
  const id = randomUUID();

  await db.runTransaction(async tx => {
    const snap = await tx.get(ref);
    const p = snap.data();

    if (!p || p.managed !== true || p.role === 'MASTER') {
      fail(404, 'Conta gerenciada não encontrada.');
    }

    if (
      kind === 'CHANGE' &&
      (!matching(p, actor) || !p.mustChangePassword)
    ) {
      fail(403, 'Entre novamente com a senha provisória.');
    }

    if (
      p.passwordOp &&
      Date.now() - p.passwordOpAt < 180000
    ) {
      fail(409, 'Existe uma operação de senha em andamento.');
    }

    if (kind === 'CHANGE' && p.passwordOp) {
      fail(409, 'Solicite ao MASTER uma nova senha provisória.');
    }

    tx.update(ref, {
      mustChangePassword: true,
      passwordOp: id,
      passwordOpAt: Date.now(),
      validAfter: Math.max(p.validAfter || 0, seconds() + 1)
    });
  });

  return id;
}

async function finish(db, ref, id, pending, validAfter) {
  await db.runTransaction(async tx => {
    const p = (await tx.get(ref)).data();

    if (p?.passwordOp !== id) {
      fail(409, 'Operação substituída.');
    }

    tx.update(ref, {
      mustChangePassword: pending,
      validAfter,
      passwordOp: FieldValue.delete(),
      passwordOpAt: FieldValue.delete(),
      passwordUpdatedAt: FieldValue.serverTimestamp()
    });
  });
}

async function verifyCurrent(t, password) {
  if (
    typeof password !== 'string' ||
    password.length > 128
  ) {
    fail(400, 'Informe a senha provisória.');
  }

  const key =
    process.env.FIREBASE_WEB_API_KEY ||
    'AIzaSyCpbdo17GIyd0kOxI6YuZRcb8OvAduX21Q';

  const r = await fetch(
    'https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' +
    encodeURIComponent(key),
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        email: t.email,
        password,
        returnSecureToken: true
      }),
      signal: AbortSignal.timeout(10000)
    }
  );

  if (!r.ok) {
    fail(
      403,
      'Não foi possível confirmar a senha provisória. Confira a senha e tente novamente.'
    );
  }

  const d = await r.json();

  if (d.localId !== t.uid) {
    fail(403, 'Credencial inválida.');
  }
}

const validEmail = s =>
  typeof s === 'string' &&
  s.length <= 254 &&
  /^[^\s@]+@[^\s@]+[.][^\s@]+$/.test(s) &&
  !s.endsWith('@' + DOMAIN);

async function resolveLogin(auth, db, b) {
  const name = usernameOf(b.username);
  const password = b.password;

  const invalid = () =>
    fail(401, 'Usuário ou senha inválidos.');

  if (
    !usernameOK(name) ||
    typeof password !== 'string' ||
    password.length < 1 ||
    password.length > 128
  ) {
    invalid();
  }

  const keyDoc = (
    await db.collection('accountUsernames').doc(name).get()
  ).data();

  if (!keyDoc?.uid) {
    invalid();
  }

  const p = (
    await db.collection('users').doc(keyDoc.uid).get()
  ).data();

  if (
    !p?.active ||
    !p.managed ||
    p.username !== name ||
    !validEmail(p.authEmail)
  ) {
    invalid();
  }

  try {
    await verifyCurrent(
      {
        email: p.authEmail,
        uid: keyDoc.uid
      },
      password
    );
  } catch {
    invalid();
  }

  return {
    email: p.authEmail
  };
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (req.method !== 'POST') {
    return res.status(405).json({
      error: 'Método não permitido.'
    });
  }

  try {
    if (
      !String(req.headers['content-type'] || '')
        .startsWith('application/json')
    ) {
      fail(415, 'Formato inválido.');
    }

    if (Number(req.headers['content-length'] || 0) > 8192) {
      fail(413, 'Solicitação muito grande.');
    }

    const b = typeof req.body === 'string'
      ? JSON.parse(req.body)
      : req.body;

    if (
      !b ||
      typeof b !== 'object' ||
      Array.isArray(b) ||
      JSON.stringify(b).length > 8192
    ) {
      fail(400, 'Solicitação inválida.');
    }

    const { auth, db } = service();

    // LOGIN PELO NOME DE USUARIO

    if (b.action === 'resolveLogin') {
      return res.status(200).json(
        await resolveLogin(auth, db, b)
      );
    }

    const header = String(req.headers.authorization || '');

    if (!header.startsWith('Bearer ')) {
      fail(401, 'Entre novamente.');
    }

    let t;

    try {
      t = await auth.verifyIdToken(header.slice(7), true);
    } catch {
      fail(401, 'Sessão inválida. Entre novamente.');
    }

    const self = db.collection('users').doc(t.uid);
    const p = (await self.get()).data();

    if (!strong(b.password)) {
      fail(
        400,
        'Use de 6 a 8 caracteres: números e, se desejar, um símbolo (!@#$%&*?_).'
      );
    }

    // CRIAR CONTA COM E-MAIL REAL

    if (b.action === 'create') {
      requireMaster(p, t);

      const username = usernameOf(b.username);

      const name = typeof b.name === 'string'
        ? b.name.trim().toUpperCase()
        : '';

      const orgId = b.orgId;
      const role = b.role;

      const email = typeof b.email === 'string'
        ? b.email.trim().toLowerCase()
        : '';

      if (
        !usernameOK(username) ||
        !goodName(name) ||
        typeof orgId !== 'string' ||
        !/^[a-zA-Z0-9_-]{1,128}$/.test(orgId) ||
        !['ADMIN', 'OPERADOR', 'CONSULTA'].includes(role) ||
        !validEmail(email)
      ) {
        fail(
          400,
          'Informe usuário, e-mail real, nome, empresa e perfil válidos.'
        );
      }

      if (
        !(await db.collection('companies').doc(orgId).get()).exists
      ) {
        fail(404, 'Empresa não cadastrada.');
      }

      const previous = await db
        .collection('users')
        .where('username', '==', username)
        .limit(1)
        .get();

      if (!previous.empty) {
        fail(409, 'Nome de usuário já utilizado.');
      }

      try {
        await auth.getUserByEmail(username + '@' + DOMAIN);
        fail(409, 'Nome de usuário já utilizado.');
      } catch (e) {
        if (e.code !== 'auth/user-not-found') {
          throw e;
        }
      }

      const keyRef = db
        .collection('accountUsernames')
        .doc(username);

      const reservation = randomUUID();

      await db.runTransaction(async tx => {
        if ((await tx.get(keyRef)).exists) {
          fail(409, 'Nome de usuário já utilizado.');
        }

        tx.create(keyRef, {
          reservation
        });
      });

      let u;

      try {
        u = await auth.createUser({
          email,
          password: b.password,
          displayName: name,
          emailVerified: false,
          disabled: false
        });

        await db.runTransaction(async tx => {
          if (
            (await tx.get(keyRef)).data()?.reservation !==
            reservation
          ) {
            fail(409, 'Reserva de usuário alterada.');
          }

          tx.create(
            db.collection('users').doc(u.uid),
            {
              name,
              role,
              orgId,
              active: true,
              managed: true,
              username,
              authEmail: email,
              mustChangePassword: true,
              validAfter: 0,
              createdAt: FieldValue.serverTimestamp(),
              createdBy: t.uid
            }
          );

          tx.set(keyRef, {
            uid: u.uid
          });
        });

      } catch (e) {
        const state = (await keyRef.get()).data();

        if (state?.uid === u?.uid && u) {
          return res.status(200).json({
            ok: true,
            username,
            uid: u.uid
          });
        }

        if (u) {
          await auth.deleteUser(u.uid);
        }

        await db.runTransaction(async tx => {
          if (
            (await tx.get(keyRef)).data()?.reservation ===
            reservation
          ) {
            tx.delete(keyRef);
          }
        });

        if (e.code === 'auth/email-already-exists') {
          fail(
            409,
            'E-mail já utilizado. Use outro e-mail ou vincule a conta existente.'
          );
        }

        throw e;
      }

      return res.status(200).json({
        ok: true,
        username,
        uid: u.uid
      });
    }

    // REDEFINICAO MANUAL PELO MASTER

    if (b.action === 'reset') {
      requireMaster(p, t);

      if (
        typeof b.uid !== 'string' ||
        !/^[a-zA-Z0-9_-]{1,128}$/.test(b.uid)
      ) {
        fail(400, 'Usuário inválido.');
      }

      const ref = db.collection('users').doc(b.uid);

      const id = await begin(
        db,
        ref,
        t,
        'RESET'
      );

      await auth.updateUser(b.uid, {
        password: b.password
      });

      await auth.revokeRefreshTokens(b.uid);

      await finish(
        db,
        ref,
        id,
        true,
        seconds() + 1
      );

      return res.status(200).json({
        ok: true
      });
    }

    // TROCA OBRIGATORIA DA SENHA PROVISORIA

    if (b.action === 'change') {
      if (
        !matching(p, t) ||
        !p.mustChangePassword ||
        p.passwordOp ||
        seconds() - t.auth_time > 900
      ) {
        fail(403, 'Entre novamente com a senha provisória.');
      }

      if (b.currentPassword === b.password) {
        fail(400, 'Escolha uma senha diferente da provisória.');
      }

      await verifyCurrent(t, b.currentPassword);

      const id = await begin(
        db,
        self,
        t,
        'CHANGE'
      );

      await auth.updateUser(t.uid, {
        password: b.password
      });

      await auth.revokeRefreshTokens(t.uid);

      await finish(
        db,
        self,
        id,
        false,
        seconds() + 1
      );

      return res.status(200).json({
        ok: true
      });
    }

    fail(400, 'Ação inválida.');

  } catch (e) {
    const status = e.status || 500;

    return res.status(status).json({
      ...(e.publicCode ? { code: e.publicCode } : {}),

      error: e.publicMessage || (
        status === 500
          ? 'Não foi possível concluir. Se houve troca de senha interrompida, o MASTER pode redefinir após 3 minutos.'
          : 'Solicitação recusada.'
      )
    });
  }
}
