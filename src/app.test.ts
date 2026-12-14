import assert from 'node:assert/strict'
import { once } from 'node:events'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'

process.env.DATABASE_URL ??= 'postgresql://test:test@127.0.0.1:5432/test'
process.env.JWT_SECRET ??= 'test-only-secret-that-is-long-enough-123'

const [{ default: app }, { pool }] = await Promise.all([import('./app.js'), import('./db.js')])
const server = app.listen(0, '127.0.0.1')
await once(server, 'listening')
const address = server.address() as AddressInfo
const baseUrl = `http://127.0.0.1:${address.port}`

after(async () => {
  await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
  await pool.end()
})

test('protected endpoints reject requests without a token', async () => {
  const response = await fetch(`${baseUrl}/api/auth/me`)
  assert.equal(response.status, 401)
  assert.deepEqual(await response.json(), { error: 'Authentication required' })
})

test('registration rejects passwords that do not meet the frontend password rules', async () => {
  const response = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'Play More', email: 'athlete@example.com', password: 'password' }),
  })
  assert.equal(response.status, 400)
  assert.match((await response.json()).error, /letter, number, and symbol/)
})

test('unknown API paths return a JSON 404', async () => {
  const response = await fetch(`${baseUrl}/api/not-a-route`)
  assert.equal(response.status, 404)
  assert.deepEqual(await response.json(), { error: 'Route not found' })
})
