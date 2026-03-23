import express from 'express';
import cookieParser from 'cookie-parser';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;

const rpName = 'Red Demo';
const rpID = 'localhost';
const origin = 'http://localhost:3000';

app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
app.use(express.static(__dirname));

const db = {
  users: new Map(),
  sessions: new Map(),
  currentChallenges: new Map(),
};

function randomId(len = 24) {
  return crypto.randomBytes(len).toString('hex');
}

function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

function upsertSession(res, email) {
  const token = randomId(18);
  db.sessions.set(token, { email, createdAt: Date.now() });
  res.cookie('demo_session', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: false,
    maxAge: 1000 * 60 * 60 * 24,
  });
}

app.get('/api/health', (_req, res) => {
  res.json({ message: 'Backend connected. Sample session + passkey endpoints are ready.' });
});

app.post('/api/signup', (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) {
    return res.status(400).json({ message: 'All signup fields are required.' });
  }

  if (db.users.has(email)) {
    return res.status(400).json({ message: 'This sample user already exists. Try signing in.' });
  }

  db.users.set(email, {
    id: randomId(12),
    name,
    email,
    passwordHash: hashPassword(password),
    credentials: [],
  });

  upsertSession(res, email);
  return res.json({ message: 'Signup successful. Backup session created.' });
});

app.post('/api/signin', (req, res) => {
  const { email, password } = req.body;
  const user = db.users.get(email);

  if (!user || user.passwordHash !== hashPassword(password)) {
    return res.status(401).json({ message: 'Invalid email or password.' });
  }

  upsertSession(res, email);
  return res.json({ message: `Signed in successfully. Welcome back, ${user.name}.` });
});

app.post('/api/passkey/register/options', async (req, res) => {
  const { email } = req.body;
  const user = db.users.get(email);
  if (!user) return res.status(404).json({ message: 'Create an account first.' });

  const options = await generateRegistrationOptions({
    rpName,
    rpID,
    userID: user.id,
    userName: user.email,
    userDisplayName: user.name,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred',
      authenticatorAttachment: 'platform',
    },
    excludeCredentials: user.credentials.map((credential) => ({
      id: credential.id,
      type: 'public-key',
    })),
  });

  db.currentChallenges.set(email, options.challenge);
  res.json({ options });
});

app.post('/api/passkey/register/verify', async (req, res) => {
  const { email, credential } = req.body;
  const user = db.users.get(email);
  if (!user) return res.status(404).json({ message: 'User not found.' });

  try {
    const verification = await verifyRegistrationResponse({
      response: credential,
      expectedChallenge: db.currentChallenges.get(email),
      expectedOrigin: origin,
      expectedRPID: rpID,
    });

    if (!verification.verified || !verification.registrationInfo) {
      return res.status(400).json({ message: 'Passkey registration could not be verified.' });
    }

    const { credentialPublicKey, credentialID, counter } = verification.registrationInfo;
    user.credentials.push({
      id: credentialID,
      publicKey: credentialPublicKey,
      counter,
      transports: credential.response?.transports || [],
    });

    upsertSession(res, email);
    return res.json({ message: 'Passkey enabled. Fingerprint / Face ID sign in is ready on this device.' });
  } catch (error) {
    return res.status(400).json({ message: error.message || 'Passkey registration failed.' });
  }
});

app.post('/api/passkey/authenticate/options', async (req, res) => {
  const { email } = req.body;
  const user = db.users.get(email);
  if (!user) return res.status(404).json({ message: 'No account found for this email.' });
  if (!user.credentials.length) {
    return res.status(400).json({ message: 'No passkey saved yet. Sign in with password and register one first.' });
  }

  const options = await generateAuthenticationOptions({
    rpID,
    userVerification: 'preferred',
    allowCredentials: user.credentials.map((credential) => ({
      id: credential.id,
      type: 'public-key',
      transports: credential.transports,
    })),
  });

  db.currentChallenges.set(email, options.challenge);
  res.json({ options });
});

app.post('/api/passkey/authenticate/verify', async (req, res) => {
  const { email, credential } = req.body;
  const user = db.users.get(email);
  if (!user) return res.status(404).json({ message: 'User not found.' });

  const authenticator = user.credentials.find((item) => {
    return Buffer.from(item.id).toString('base64url') === credential.rawId;
  });

  if (!authenticator) {
    return res.status(404).json({ message: 'Saved passkey not found for this user.' });
  }

  try {
    const verification = await verifyAuthenticationResponse({
      response: credential,
      expectedChallenge: db.currentChallenges.get(email),
      expectedOrigin: origin,
      expectedRPID: rpID,
      authenticator: {
        credentialID: authenticator.id,
        credentialPublicKey: authenticator.publicKey,
        counter: authenticator.counter,
        transports: authenticator.transports,
      },
    });

    if (!verification.verified) {
      return res.status(401).json({ message: 'Passkey verification failed.' });
    }

    authenticator.counter = verification.authenticationInfo.newCounter;
    upsertSession(res, email);
    return res.json({ message: `Biometric sign in successful. Session cookie issued for ${email}.` });
  } catch (error) {
    return res.status(400).json({ message: error.message || 'Biometric sign in failed.' });
  }
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Red Demo running at ${origin}`);
});
