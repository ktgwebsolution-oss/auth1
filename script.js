const modeButtons = document.querySelectorAll('.mode-btn');
const cards = {
  signin: document.getElementById('signinCard'),
  signup: document.getElementById('signupCard'),
};
const statusCard = document.getElementById('statusCard');
const statusText = document.getElementById('statusText');

function setStatus(message, type = 'warning') {
  statusText.textContent = message;
  statusCard.classList.remove('success', 'warning', 'error');
  statusCard.classList.add(type);
}

function switchMode(mode) {
  modeButtons.forEach((btn) => btn.classList.toggle('active', btn.dataset.mode === mode));
  Object.entries(cards).forEach(([key, card]) => card.classList.toggle('active', key === mode));
  setStatus(
    mode === 'signin'
      ? 'Ready for returning users. Try email sign in or use passkey if this device already has one.'
      : 'Create a sample account first, then enable biometric login on this device.',
    'warning'
  );
}

modeButtons.forEach((btn) => {
  btn.addEventListener('click', () => switchMode(btn.dataset.mode));
});

async function postJSON(url, payload) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify(payload),
  });

  let data;
  try {
    data = await res.json();
  } catch {
    throw new Error('Server response was invalid.');
  }

  if (!res.ok) {
    throw new Error(data.message || 'Request failed.');
  }
  return data;
}

async function checkServer() {
  try {
    const res = await fetch('/api/health', { credentials: 'include' });
    if (!res.ok) throw new Error();
    const data = await res.json();
    setStatus(data.message, 'success');
  } catch {
    setStatus('Demo backend not running. UI works, but WebAuthn actions need the included Node server.', 'warning');
  }
}

function arrayBufferToBase64(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

function base64ToUint8Array(base64) {
  const padding = '='.repeat((4 - base64.length % 4) % 4);
  const base64Safe = (base64 + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64Safe);
  return Uint8Array.from([...raw].map((char) => char.charCodeAt(0)));
}

function publicKeyFromServer(options) {
  return {
    ...options,
    challenge: base64ToUint8Array(options.challenge),
    user: options.user
      ? { ...options.user, id: base64ToUint8Array(options.user.id) }
      : undefined,
    allowCredentials: options.allowCredentials?.map((cred) => ({
      ...cred,
      id: base64ToUint8Array(cred.id),
    })),
    excludeCredentials: options.excludeCredentials?.map((cred) => ({
      ...cred,
      id: base64ToUint8Array(cred.id),
    })),
  };
}

function credentialToJSON(credential) {
  if (credential instanceof ArrayBuffer) {
    return arrayBufferToBase64(credential);
  }
  if (Array.isArray(credential)) {
    return credential.map(credentialToJSON);
  }
  if (credential && typeof credential === 'object') {
    const obj = {};
    for (const key in credential) obj[key] = credentialToJSON(credential[key]);
    return obj;
  }
  return credential;
}

document.getElementById('signupForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const payload = Object.fromEntries(form.entries());

  try {
    const data = await postJSON('/api/signup', payload);
    setStatus(`${data.message} Now click “Enable Fingerprint / Face ID”.`, 'success');
    switchMode('signup');
  } catch (error) {
    setStatus(error.message, 'error');
  }
});

document.getElementById('signinForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const payload = Object.fromEntries(form.entries());

  try {
    const data = await postJSON('/api/signin', payload);
    setStatus(data.message, 'success');
  } catch (error) {
    setStatus(error.message, 'error');
  }
});

document.getElementById('passkeyRegisterBtn').addEventListener('click', async () => {
  try {
    if (!window.PublicKeyCredential) {
      throw new Error('This browser does not support passkeys / WebAuthn.');
    }

    const email = document.querySelector('#signupForm input[name="email"]').value.trim();
    if (!email) throw new Error('Enter your signup email first.');

    const optionsResponse = await postJSON('/api/passkey/register/options', { email });
    const publicKey = publicKeyFromServer(optionsResponse.options);
    const credential = await navigator.credentials.create({ publicKey });
    const verification = await postJSON('/api/passkey/register/verify', {
      email,
      credential: credentialToJSON(credential),
    });

    setStatus(verification.message, 'success');
  } catch (error) {
    setStatus(error.message, 'error');
  }
});

document.getElementById('passkeyLoginBtn').addEventListener('click', async () => {
  try {
    if (!window.PublicKeyCredential) {
      throw new Error('This browser does not support passkeys / WebAuthn.');
    }

    const email = document.querySelector('#signinForm input[name="email"]').value.trim();
    if (!email) throw new Error('Enter your email before starting passkey sign in.');

    const optionsResponse = await postJSON('/api/passkey/authenticate/options', { email });
    const publicKey = publicKeyFromServer(optionsResponse.options);
    const assertion = await navigator.credentials.get({ publicKey });
    const verification = await postJSON('/api/passkey/authenticate/verify', {
      email,
      credential: credentialToJSON(assertion),
    });

    setStatus(verification.message, 'success');
  } catch (error) {
    setStatus(error.message, 'error');
  }
});

checkServer();
