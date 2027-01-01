// The same attacks against both stacks. MODE=vulnerable expects them to work, MODE=hardened to fail.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import net from 'node:net'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { shopAttacks } from './shop.mjs'
import { uiAttacks } from './ui.mjs'
import { aiAttacks } from './ai.mjs'
import { ragAttacks } from './rag.mjs'
import { opsAttacks } from './ops.mjs'
import { hardeningAttacks } from './hardening.mjs'
import { agentAttacks } from './agents.mjs'

const vulnerable = process.env.MODE === 'vulnerable'
const root = fileURLToPath(new URL('..', import.meta.url))
const base = vulnerable ? 'http://127.0.0.1:8081' : 'https://127.0.0.1:8443'

const search = (params) => fetch(`${base}/api/products?${new URLSearchParams(params)}`)

const POSTGRES = 'pgvector/pgvector:pg17@sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061'
const NGINX = 'nginx:stable-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce' // has curl
const certs = `${root}secrets/certs`

/** An extra container on one of the stack's networks: what an attacker inside the network can do. */
const insider = (network, image, args) => spawnSync('docker', ['run', '--rm',
  '--network', vulnerable ? 'portal-vulnerable_default' : `portal_${network}`,
  '-v', `${certs}:/c:ro`, image, ...args], { encoding: 'utf8' })

/**
 * Connects to the database from the backend network. With `certificate` it presents that client
 * certificate; `sslmode` can switch encryption off. Returns the output, or throws the error text.
 */
function sql(user, password, statement,
  { certificate = user, database = 'portal', sslmode = vulnerable ? 'disable' : 'verify-full' } = {}) {
  let target = `host=db dbname=${database} user=${user} sslmode=${sslmode}`
  if (sslmode !== 'disable') target += ' sslrootcert=/c/ca.crt'
  let prepare = ''
  if (certificate && !vulnerable) {
    prepare = `install -m 600 /c/${certificate}.key /tmp/key && `
    target += ` sslcert=/c/${certificate}.crt sslkey=/tmp/key`
  }
  const result = insider('data', POSTGRES, ['bash', '-c',
    `${prepare}PGPASSWORD="$1" exec psql "$2" -tAc "$3"`, 'psql', password, target, statement])
  if (result.status !== 0) throw new Error(result.stderr)
  return result.stdout.trim()
}

/** docker compose, for whichever stack is being attacked. */
function compose(args, options = {}) {
  const file = vulnerable ? 'compose.vulnerable.yaml' : 'compose.yaml'
  const plugin = spawnSync('docker', ['compose', 'version']).status === 0
  return spawnSync(plugin ? 'docker' : 'docker-compose', [...(plugin ? ['compose'] : []), '-f', file, ...args],
    { cwd: root, encoding: 'utf8', ...options })
}

/** Looks at or resets data as the database administrator, over the socket inside the database container. */
function admin(statement) {
  const result = compose(['exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'portal', '-tAc', statement])
  if (result.status !== 0) throw new Error(result.stderr)
  return result.stdout.trim()
}

/** What a service has printed, for example the monitor's alerts. */
const logs = (service) => compose(['logs', '--no-log-prefix', service]).stdout

/** Calls the API from the application network, bypassing the proxy. Returns the HTTP status, or 0 if refused. */
function callApi(certificate) {
  const url = vulnerable ? 'http://api:8080/api/products' : 'https://api:8443/api/products'
  const identity = certificate ? ['--cert', `/c/${certificate}.crt`, '--key', `/c/${certificate}.key`] : []
  const trust = vulnerable ? [] : ['--cacert', '/c/ca.crt']
  const result = insider('app', NGINX,
    ['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', '-m', '10', ...trust, ...identity, url])
  return Number(result.stdout)
}

const password = (name) => vulnerable ? 'postgres' : readFileSync(`${certs}/../${name}_password`, 'utf8')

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
  assert.equal(sql('app', password('app'), 'select count(*) from products'), '3')
  assert.throws(() => sql('app', password('app'), 'delete from orders'), /permission denied/)
  assert.throws(() => sql('app', password('app'), 'drop table products'), /must be owner/)
})

test('D4: the database port is open', async () => {
  assert.equal(await reachable(vulnerable ? 55432 : 5432), vulnerable)
})

test('D5: the default superuser password works over the network', () => {
  const login = () => sql('postgres', 'postgres', 'select 1', { certificate: null })
  if (vulnerable) assert.equal(login(), '1')
  else assert.throws(login, /pg_hba.conf/)
})

test('I1: the database accepts an unencrypted connection', () => {
  const login = () => sql(vulnerable ? 'postgres' : 'app', password('app'), 'select 1', { sslmode: 'disable', certificate: null })
  if (vulnerable) assert.equal(login(), '1')
  else assert.throws(login, /no encryption/)
})

test('I1: the API connects to the database without encryption', async () => {
  await search({ q: 'key' }) // make sure the API holds a connection
  const user = vulnerable ? 'postgres' : 'app'
  const query = `select distinct s.ssl from pg_stat_ssl s join pg_stat_activity a using (pid)
    where a.usename = '${user}' and a.application_name = 'PostgreSQL JDBC Driver'`
  assert.equal(sql(user, password('app'), query), vulnerable ? 'f' : 't')
})

test('Zero trust: a stolen password alone opens the database', { skip: vulnerable && 'no certificates here' }, () => {
  assert.throws(() => sql('app', password('app'), 'select 1', { certificate: null }), /valid client certificate/)
})

test('Zero trust: a caller inside the network needs no identity to use the API', () => {
  // Vulnerable: 200. Hardened: the TLS handshake itself fails.
  assert.equal(callApi(null), vulnerable ? 200 : 0)
})

test('Zero trust: only the proxy may call the API', { skip: vulnerable && 'no certificates here' }, () => {
  assert.equal(callApi('proxy'), 200)
  assert.equal(callApi('rogue'), 0, 'a certificate from another authority must fail')
  assert.equal(callApi('app'), 401, 'a trusted certificate of another service is still refused')
})

test('I1: the browser connection can be made without TLS', async () => {
  const response = await fetch(`http://127.0.0.1:${vulnerable ? 8081 : 8443}/api/health`)
  assert.equal(response.status, vulnerable ? 200 : 400)
})

test('only listed endpoints answer', async () => {
  assert.equal((await fetch(`${base}/api/anything`)).status, vulnerable ? 403 : 401)
})

const people = shopAttacks({
  vulnerable, base, sql, admin, password,
  secret: (name) => readFileSync(`${root}/secrets/${name}`, 'utf8'),
  insider: (network, args) => insider(network, NGINX, args),
})
uiAttacks({ vulnerable, base, admin, root, ...people })
aiAttacks({ vulnerable, admin, ...people })
ragAttacks({ vulnerable, admin, ...people })
agentAttacks({ vulnerable, base, admin, compose, ...people, signIn: { password: vulnerable ? undefined : readFileSync(`${certs}/../user_password`, 'utf8') } })
opsAttacks({ vulnerable, base, sql, admin, password, logs, ca: vulnerable ? undefined : readFileSync(`${certs}/ca.crt`), ...people })
hardeningAttacks({ vulnerable, base, root, certs, compose, image: POSTGRES, fakeImage: NGINX })
