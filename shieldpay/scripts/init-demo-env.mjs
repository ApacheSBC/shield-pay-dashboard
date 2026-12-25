import { generateKeyPairSync, randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const target = fileURLToPath(new URL('../.env', import.meta.url))
const secret = () => randomBytes(32).toString('base64url')
const { privateKey, publicKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
})
const settings = {
  PORT: '8788', NODE_ENV: 'development',
  CARD_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
  JWT_PRIVATE_KEY: privateKey.trim().replace(/\n/g, '\\n'),
  JWT_PUBLIC_KEY: publicKey.trim().replace(/\n/g, '\\n'),
  ADMIN_EMAIL: 'admin@example.test', ADMIN_PASSWORD: secret(),
  ADMIN_MFA_SECRET: secret(), SESSION_SECRET: secret(),
  INBOUND_WEBHOOK_SECRET: secret(), INBOUND_WEBHOOK_AUTH_TOKEN: secret(),
  ENABLE_OUTBOUND_WEBHOOKS: 'false',
}
try {
  writeFileSync(target, Object.entries(settings).map(([k, v]) => k + '=' + v).join('\n') + '\n',
    { flag: 'wx', mode: 0o600 })
  console.log('Created local .env. Keep it private; admin credentials are stored in that file.')
} catch (error) {
  if (error.code !== 'EEXIST') throw error
  console.error('Existing .env not overwritten.')
  process.exitCode = 1
}
