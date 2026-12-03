// Runs the authorization server (127.0.0.1:9000) and the demo client (localhost:3000).
// Different hostnames give the two apps separate cookie jars in the browser.
// Override ports with AUTH_PORT / CLIENT_PORT if they are taken.
import { createAuthServer } from './server/auth-server.js';
import { createClientApp } from './client/client-app.js';

const AUTH_PORT = Number(process.env.AUTH_PORT ?? 9000);
const CLIENT_PORT = Number(process.env.CLIENT_PORT ?? 3000);
const ISSUER = `http://127.0.0.1:${AUTH_PORT}`;
const CLIENT_ORIGIN = `http://localhost:${CLIENT_PORT}`;

const authServer = createAuthServer({
  issuer: ISSUER,
  clients: {
    'demo-client': { name: 'Demo Client', redirectUris: [`${CLIENT_ORIGIN}/callback`], scopes: ['profile', 'read'] },
  },
  users: { alice: { password: 'wonderland', name: 'Alice Liddell' } },
  ttl: { access: 60 }, // short-lived on purpose so you can watch refresh happen
});

const client = createClientApp({
  issuer: ISSUER,
  clientId: 'demo-client',
  redirectUri: `${CLIENT_ORIGIN}/callback`,
  scope: 'profile read',
  resourceUrl: `${ISSUER}/api/me`,
});

const fail = (name, port) => (err) => {
  console.error(`${name} could not listen on port ${port}: ${err.code}. Try ${name === 'Client' ? 'CLIENT_PORT' : 'AUTH_PORT'}=<port> npm start`);
  process.exit(1);
};
authServer.on('error', fail('Auth server', AUTH_PORT)).listen(AUTH_PORT, '127.0.0.1', () => console.log(`Authorization server  ${ISSUER}`));
client.on('error', fail('Client', CLIENT_PORT)).listen(CLIENT_PORT, 'localhost', () =>
  console.log(`Client app            ${CLIENT_ORIGIN}   (sign in as alice / wonderland)`),
);
