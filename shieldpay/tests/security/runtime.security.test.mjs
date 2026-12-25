import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomBytes, createHmac } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer } from 'node:net'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'

const project = fileURLToPath(new URL('../../', import.meta.url))
const secret = () => randomBytes(32).toString('base64url')
const adminPassword = secret()
const webhookSecret = secret()
const webhookToken = secret()
let dbDir, child, url, merchantToken, otherToken, adminToken, customerId, cardId
async function request(path, { method = 'GET', token, body, headers = {}, raw } = {}) {
  const res = await fetch(url + '/api' + path, {
    method,
    headers: {
      ...(token ? { authorization: 'Bearer ' + token } : {}),
      ...(body !== undefined || raw !== undefined ? { 'content-type': 'application/json' } : {}),
      ...headers,
    },
    body: raw ?? (body === undefined ? undefined : JSON.stringify(body)),
    signal: AbortSignal.timeout(10000),
  })
  return { status: res.status, data: await res.json(), headers: res.headers }
}
before(async () => {
  dbDir = await mkdtemp(join(tmpdir(), 'shieldpay-test-'))
  const reservation = createServer()
  await new Promise(resolve => reservation.listen(0, '127.0.0.1', resolve))
  const port = reservation.address().port
  await new Promise(resolve => reservation.close(resolve))
  url = 'http://127.0.0.1:' + port
  const keys = generateKeyPairSync('rsa', { modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' } })
  child = spawn(process.execPath, ['server.js'], { cwd: project, stdio: 'ignore', env: {
    ...process.env, NODE_ENV: 'development', PORT: String(port), DATABASE_PATH: join(dbDir, 'test.db'),
    JWT_PRIVATE_KEY: keys.privateKey, JWT_PUBLIC_KEY: keys.publicKey,
    CARD_ENCRYPTION_KEY: randomBytes(32).toString('base64'), SESSION_SECRET: secret(),
    ADMIN_EMAIL: 'admin@example.test', ADMIN_PASSWORD: adminPassword, ADMIN_MFA_SECRET: secret(),
    INBOUND_WEBHOOK_SECRET: webhookSecret, INBOUND_WEBHOOK_AUTH_TOKEN: webhookToken,
    REDIS_SESSION_URL: '', RATE_LIMIT_REDIS_URL: '', ENABLE_OUTBOUND_WEBHOOKS: 'false',
    WEBHOOK_ALLOWED_HOSTS: '', ENABLE_REQUEST_BODY_LOGS: 'false', CORS_ALLOWED_ORIGINS: '',
  } })
  let ready = false
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw new Error('Local app exited during test startup')
    try {
      const result = await request('/health')
      if (result.status === 200) { ready = true; break }
    } catch {}
    await delay(200)
  }
  assert.ok(ready, 'Local app is ready')
  const merchant = await request('/auth/login', { method: 'POST', body: { email: 'merchant@demo.com', password: 'Demo1234!' } })
  assert.equal(merchant.status, 200)
  merchantToken = merchant.data.token
  assert.ok(merchant.headers.get('set-cookie').includes('HttpOnly'))
  const other = await request('/auth/register', { method: 'POST', body: { email: 'other@example.test', password: secret() } })
  assert.equal(other.status, 201)
  otherToken = other.data.token
  const admin = await request('/auth/login', { method: 'POST', body: { email: 'admin@example.test', password: adminPassword } })
  assert.equal(admin.status, 200)
  adminToken = admin.data.token
  const customers = await request('/customers', { token: merchantToken })
  assert.equal(customers.status, 200)
  customerId = customers.data.customers[0].id
  const cards = await request('/cards', { token: merchantToken })
  assert.equal(cards.status, 200)
  cardId = cards.data.cards.find(card => card.customer_id === customerId).id
}, { timeout: 35000 })
after(async () => {
  if (child && child.exitCode === null) {
    const exited = new Promise(resolve => child.once('exit', resolve))
    child.kill()
    await exited
  }
  if (dbDir) await rm(dbDir, { recursive: true, force: true })
})
test('protected API rejects unauthenticated and tampered bearer tokens', async () => {
  assert.equal((await request('/customers')).status, 401)
  assert.equal((await request('/customers', { token: merchantToken + 'x' })).status, 401)
})
test('merchant cannot access admin API; administrator can', async () => {
  assert.equal((await request('/admin/users', { token: merchantToken })).status, 403)
  assert.equal((await request('/admin/users', { token: adminToken })).status, 200)
})
test('cross-merchant reads, updates and payments are rejected', async () => {
  assert.equal((await request('/customers/' + customerId, { token: otherToken })).status, 404)
  assert.equal((await request('/cards/' + cardId, { token: otherToken, method: 'PUT', body: { label: 'blocked' } })).status, 404)
  assert.equal((await request('/payments/process', { token: otherToken, method: 'POST', body: { cardId, amountDollars: 2 } })).status, 400)
})
test('card responses and exports mask sensitive fields', async () => {
  const result = await request('/settings/export', { token: merchantToken })
  assert.equal(result.status, 200)
  assert.ok(result.data.cards.length)
  for (const card of result.data.cards) {
    assert.match(card.primaryAccountNumberMasked, /^\*+\d{4}$/)
    assert.equal(card.cardVerificationValue, null)
    for (const field of ['pan_plain', 'cvv_plain', 'pan_encrypted', 'cvv_encrypted']) assert.ok(!(field in card))
  }
})
test('invalid card expiry is rejected and valid lab payment stays masked', async () => {
  assert.equal((await request('/cards/' + cardId, { token: merchantToken, method: 'PUT', body: { expMonth: 13 } })).status, 400)
  const result = await request('/payments/process', { token: merchantToken, method: 'POST', body: { cardId, customerId, amountDollars: 2 } })
  assert.equal(result.status, 201)
  assert.match(result.data.transaction.panMasked, /^\*+\d{4}$/)
})
test('webhook rejects missing auth and altered body, accepts signed synthetic event', async () => {
  const stamp = String(Math.floor(Date.now() / 1000))
  const raw = JSON.stringify({ type: 'demo.event' })
  const signature = 'sha256=' + createHmac('sha256', webhookSecret).update(stamp + '.' + raw).digest('hex')
  const headers = { 'x-webhook-timestamp': stamp, 'x-webhook-signature': signature }
  assert.equal((await request('/webhooks/incoming', { method: 'POST', raw, headers })).status, 401)
  headers.authorization = 'Bearer ' + webhookToken
  assert.equal((await request('/webhooks/incoming', { method: 'POST', raw: raw + ' ', headers })).status, 401)
  assert.equal((await request('/webhooks/incoming', { method: 'POST', raw, headers })).status, 200)
})
