// The same attacks against both stacks. MODE=vulnerable expects them to work, MODE=hardened to fail.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import net from 'node:net'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const vulnerable = process.env.MODE === 'vulnerable'
const root = fileURLToPath(new URL('..', import.meta.url))
const base = `http://127.0.0.1:${vulnerable ? 8081 : 8080}`
const file = vulnerable ? 'compose.vulnerable.yaml' : 'compose.yaml'
const plugin = spawnSync('docker', ['compose', 'version']).status === 0

const search = (params) => fetch(`${base}/api/products?${new URLSearchParams(params)}`)

/** Runs SQL inside the database container, logging in over the network so the password is checked. */
function sql(user, password, statement) {
  const args = ['-f', file, 'exec', '-T', '-e', `PGPASSWORD=${password}`, 'db',
    'psql', '-h', 'db', '-U', user, '-d', 'portal', '-tAc', statement]
  const [command, all] = plugin ? ['docker', ['compose', ...args]] : ['docker-compose', args]
  return execFileSync(command, all, { cwd: root, encoding: 'utf8', stdio: 'pipe' }).trim()
}

const reachable = (port) => new Promise((resolve) => {
  const socket = net.connect({ host: '127.0.0.1', port })
  socket.once('connect', () => { socket.destroy(); resolve(true) })
  socket.once('error', () => resolve(false))
})

test('normal search works', async () => {
  const found = await (await search({ q: 'key' })).json()
  assert.deepEqual(found.map((p) => p.name), ['Keyboard'])
})

test('D1: UNION injection in the search box reads other tables', async () => {
  const body = await (await search({ q: "zzz%' union select id, address, total from orders -- " })).text()
  assert.equal(body.includes('Cedar Lane'), vulnerable, body)
})

test('D1: injection through the sort parameter', async () => {
  const response = await search({ sort: '(select 1/0)' })
  // Vulnerable: our SQL runs and fails inside the database (500). Hardened: refused up front (400).
  assert.equal(response.status, vulnerable ? 500 : 400)
})

test('D2: the application account can read private tables', () => {
  if (vulnerable) {
    assert.equal(sql('postgres', 'postgres', 'select rolsuper from pg_roles where rolname = current_user'), 't')
    return
  }
  const password = readFileSync(`${root}/secrets/app_password`, 'utf8')
  assert.equal(sql('app', password, 'select count(*) from products'), '3')
  assert.throws(() => sql('app', password, 'select * from orders'), /permission denied/)
  assert.throws(() => sql('app', password, 'drop table products'), /must be owner/)
})

test('D4: the database port is open', async () => {
  assert.equal(await reachable(vulnerable ? 55432 : 5432), vulnerable)
})

test('D5: the default password works', () => {
  const login = () => sql('postgres', 'postgres', 'select 1')
  if (vulnerable) assert.equal(login(), '1')
  else assert.throws(login, /password authentication failed/)
})

test('only listed endpoints answer', async () => {
  assert.equal((await fetch(`${base}/api/anything`)).status, 403)
})
