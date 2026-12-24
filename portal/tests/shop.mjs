// Phase 2 attacks: login, roles, orders, refunds, row-level security and the audit log.
import assert from 'node:assert/strict'
import { test } from 'node:test'

export function shopAttacks({ vulnerable, base, sql, admin, password, insider, secret }) {
  const json = { 'Content-Type': 'application/json' }

  /** A minimal browser: keeps cookies and never follows redirects by itself. */
  function browser() {
    const jar = new Map()
    const seen = []
    async function go(url, options = {}) {
      const headers = { ...options.headers }
      if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
      const response = await fetch(new URL(url, base), { ...options, headers, redirect: 'manual' })
      for (const line of response.headers.getSetCookie()) {
        seen.push(line)
        const [pair] = line.split(';')
        const name = pair.slice(0, pair.indexOf('='))
        const value = pair.slice(pair.indexOf('=') + 1)
        if (value) jar.set(name, value)
        else jar.delete(name)
      }
      return response
    }
    async function post(path, body, { csrf = true } = {}) {
      const headers = { ...json }
      if (csrf) {
        await go('/api/csrf')
        headers['X-XSRF-TOKEN'] = jar.get('XSRF-TOKEN') ?? ''
      }
      return go(path, { method: 'POST', headers, body: JSON.stringify(body) })
    }
    return { go, post, jar, seen }
  }

  /** Signs in through Keycloak the way a person would. Returns the browser and whether it worked. */
  async function signIn(user, pass = secret('user_password')) {
    const b = browser()
    const start = await b.go('/oauth2/authorization/keycloak')
    const authorize = start.headers.get('location')
    const page = await (await b.go(authorize)).text()
    const action = page.match(/action="([^"]+)"/)[1].replaceAll('&amp;', '&')
    const submitted = await b.go(action, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ username: user, password: pass }).toString(),
    })
    const callback = submitted.headers.get('location')
    if (callback?.startsWith(`${base}/login/oauth2/code/`)) await b.go(callback)
    return { ...b, authorize, ok: (await b.go('/api/me')).status === 200 }
  }

  const sessions = new Map()
  async function as(user) {
    if (!sessions.has(user)) sessions.set(user, await signIn(user))
    const session = sessions.get(user)
    assert.ok(session.ok, `${user} could not sign in`)
    return session
  }

  /** The caller for a customer action: a real session when hardened, just a claim when vulnerable. */
  const customer = async () => (vulnerable ? browser() : as('alice'))
  const clearRefunds = () => admin('delete from refunds')
  const status = () => admin('select status from refunds')

  test('A1: read another customer\'s order by changing the number', async () => {
    const response = await (await customer()).go('/api/orders/102')
    const body = await response.text()
    assert.equal(body.includes('Cedar Lane'), vulnerable, body)
    assert.equal(response.status, vulnerable ? 200 : 404)
  })

  test('A4: claim to be someone else with a header or a forged token', async () => {
    const forged = `${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from('{"preferred_username":"bob","roles":["SUPPORT"]}').toString('base64url')}.`
    const response = await browser().go('/api/orders', { headers: { 'X-User': 'bob', Authorization: `Bearer ${forged}` } })
    assert.equal(response.status, vulnerable ? 200 : 401)
    if (vulnerable) assert.match(await response.text(), /Cedar Lane/)
  })

  test('A2: approve a refund without being support', async () => {
    clearRefunds()
    const alice = await customer()
    const refund = await (await alice.post('/api/refunds', { orderId: '101', amount: '40' })).json()
    const attempt = await alice.post(`/api/support/refunds/${refund.id}`, { approve: true })
    assert.equal(attempt.status, vulnerable ? 200 : 403)
    assert.equal(status(), vulnerable ? 'APPROVED' : 'PENDING')
    if (!vulnerable) {
      assert.equal((await (await as('sam')).post(`/api/support/refunds/${refund.id}`, { approve: true })).status, 200)
      assert.equal(status(), 'APPROVED')
    }
  })

  test('A5: add "status": "APPROVED" to a refund request', async () => {
    clearRefunds()
    await (await customer()).post('/api/refunds', { orderId: '101', amount: '40', status: 'APPROVED' })
    assert.equal(status(), vulnerable ? 'APPROVED' : 'PENDING')
  })

  test('Refund more than the order is worth', async () => {
    clearRefunds()
    const response = await (await customer()).post('/api/refunds', { orderId: '101', amount: '9999' })
    assert.equal(response.status, vulnerable ? 200 : 400)
  })

  test('A10: send five refund requests at the same moment', async () => {
    clearRefunds()
    const alice = await customer()
    await alice.go('/api/csrf')
    const headers = { ...json, 'X-XSRF-TOKEN': alice.jar.get('XSRF-TOKEN') ?? '' }
    const body = JSON.stringify({ orderId: '101', amount: '40' })
    const codes = (await Promise.all(Array.from({ length: 5 }, () =>
      alice.go('/api/refunds', { method: 'POST', headers, body })))).map((r) => r.status)
    const accepted = codes.filter((c) => c === 200).length
    if (vulnerable) assert.ok(accepted > 1, `${codes}`)
    else assert.equal(accepted, 1, `${codes}`)
  })

  test('B3: another site submits a request without the CSRF token', async () => {
    clearRefunds()
    const response = await (await customer()).post('/api/refunds', { orderId: '101', amount: '40' }, { csrf: false })
    assert.equal(response.status, vulnerable ? 200 : 403)
  })

  test('B9: another website is allowed to read API answers', async () => {
    const response = await fetch(`${base}/api/orders`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'GET' },
    })
    assert.equal(response.headers.get('access-control-allow-origin'), vulnerable ? 'https://evil.example' : null)
  })

  test('D3: a query that forgets the owner filter', () => {
    const ids = (output) => output.split('\n').filter((line) => /^\d+$/.test(line))
    if (vulnerable) {
      assert.deepEqual(ids(sql('postgres', 'postgres', 'select id from orders order by id')), ['101', '102'])
      return
    }
    assert.deepEqual(ids(sql('app', password('app'), 'select id from orders')), [])
    assert.deepEqual(ids(sql('app', password('app'), "select set_config('app.user', 'alice', false); select id from orders")), ['101'])
  })

  test('D7: the application account erases the audit trail', () => {
    admin("insert into audit_log (actor, action, detail) values ('test', 'TEST', 'row')")
    if (vulnerable) {
      assert.match(sql('postgres', 'postgres', "delete from audit_log where actor = 'test'"), /DELETE 1|^$/)
      return
    }
    for (const statement of ['delete from audit_log', "update audit_log set actor = 'x'", 'select * from audit_log']) {
      assert.throws(() => sql('app', password('app'), statement), /permission denied/)
    }
  })

  const hardenedOnly = { skip: vulnerable && 'the vulnerable stack has no login' }

  test('B2: the session cookie is protected and no token reaches the browser', hardenedOnly, async () => {
    const alice = await as('alice')
    const cookie = alice.seen.filter((line) => line.startsWith('__Host-SESSION=')).at(-1)
    for (const flag of [/; Secure/i, /; HttpOnly/i, /; SameSite=Strict/i, /; Path=\//i]) assert.match(cookie, flag)
    assert.doesNotMatch(cookie, /Domain=/i)
    assert.deepEqual(await (await alice.go('/api/me')).json(), { name: 'alice', support: false })
  })

  test('Login uses PKCE and only our redirect address', hardenedOnly, async () => {
    const alice = await as('alice')
    assert.match(alice.authorize, /code_challenge_method=S256/)
    const hijack = new URL(alice.authorize)
    hijack.searchParams.set('redirect_uri', 'https://evil.example/steal')
    assert.equal((await browser().go(hijack.href)).status, 400)
  })

  test('A3: guess a password until it works', hardenedOnly, async () => {
    for (let i = 0; i < 6; i++) assert.equal((await signIn('dave', `guess-${i}`)).ok, false)
    assert.equal((await signIn('dave')).ok, false, 'the account should now be locked, even for the right password')
  })

  test('I2: reach the Keycloak admin console from outside', hardenedOnly, async () => {
    for (const path of ['/auth/admin/', '/auth/admin/master/console/', '/auth/realms/master', '/auth/%61dmin/']) {
      assert.equal((await fetch(`${base}${path}`, { redirect: 'manual' })).status, 404, path)
    }
  })

  test('Zero trust: a caller without a certificate reaches Keycloak', hardenedOnly, () => {
    const result = insider('frontend', ['curl', '-sk', '-o', '/dev/null', '-w', '%{http_code}', '-m', '10',
      'https://keycloak:8443/auth/realms/portal'])
    assert.equal(result.stdout, '000')
  })

  test('Zero trust: the application account opens Keycloak\'s database', hardenedOnly, () => {
    assert.throws(() => sql('app', password('app'), 'select 1', { database: 'keycloak' }), /pg_hba.conf/)
  })

  test('Signing out ends the session on the server', hardenedOnly, async () => {
    const bob = await signIn('bob')
    const stolen = bob.jar.get('__Host-SESSION')
    assert.equal((await bob.post('/logout')).status, 204)
    const replay = await browser().go('/api/me', { headers: { Cookie: `__Host-SESSION=${stolen}` } })
    assert.equal(replay.status, 401)
  })

  test('Logins and refused requests are in the audit log', hardenedOnly, async () => {
    await (await as('alice')).go('/api/support/refunds')
    const actions = admin("select distinct action from audit_log where actor = 'alice'")
    assert.match(actions, /LOGIN/)
    assert.match(actions, /ACCESS_DENIED/)
    assert.match(actions, /REFUND_REQUESTED/)
  })

  return { as, browser, customer, support: async () => (vulnerable ? browser() : as('sam')) }
}
