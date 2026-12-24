// Phase 6 attacks: flooding, slow requests, and actions that nobody notices.
import assert from 'node:assert/strict'
import net from 'node:net'
import { test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import tls from 'node:tls'

export function opsAttacks({ vulnerable, base, sql, admin, password, logs, ca, as, browser, customer }) {
  const person = async (name) => (vulnerable ? browser() : as(name))
  const alerts = () => logs('monitor')

  /** Waits for the monitor, which looks every few seconds. */
  async function alerted(line) {
    for (let i = 0; i < 20 && !alerts().includes(line); i++) await sleep(1000)
    assert.ok(alerts().includes(line), `${line} missing from:\n${alerts()}`)
  }

  test('I7: someone tries other people\'s order numbers and nobody notices', async () => {
    const bob = await person('bob')
    for (let id = 1001; id <= 1006; id++) await bob.go(`/api/orders/${id}`)
    if (vulnerable) {
      assert.equal(admin("select count(*) from audit_log where actor = 'bob'"), '0')
      return
    }
    assert.ok(Number(admin("select count(*) from audit_log where actor = 'bob' and action = 'REFUSED'")) >= 6)
    await alerted('ALERT REPEATED_REFUSALS bob')
  })

  test('I7: a burst of refunds and heavy use of the assistant', { skip: vulnerable && 'the vulnerable stack has no monitor' }, async () => {
    const alice = await customer()
    for (let i = 0; i < 5; i++) {
      admin('delete from refunds')
      assert.equal((await alice.post('/api/refunds', { orderId: '101', amount: '1' })).status, 200)
    }
    await alerted('ALERT REFUND_BURST *')
    const bob = await as('bob')
    for (let i = 0; i < 8; i++) await bob.post('/api/chat', { message: 'say: hello' })
    await alerted('ALERT HEAVY_ASSISTANT_USE bob')
  })

  test('D7: the application writes a false time into the audit trail', () => {
    const forge = () => sql(vulnerable ? 'postgres' : 'app', password('app'),
      "insert into audit_log (at, actor, action, detail) values ('2000-01-01', 'x', 'FORGED', 'old')")
    if (vulnerable) assert.match(forge(), /INSERT 0 1|^$/)
    else assert.throws(forge, /permission denied/)
  })

  test('I8: one slow query holds the database', () => {
    const slow = () => sql(vulnerable ? 'postgres' : 'app', password('app'), 'select pg_sleep(8)')
    if (vulnerable) assert.doesNotThrow(slow)
    else assert.throws(slow, /statement timeout/)
  })

  test('I8: a request that is never finished holds a connection', async () => {
    const closed = await new Promise((resolve) => {
      const start = () => socket.write('GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n') // no blank line: never complete
      const socket = vulnerable
        ? net.connect({ host: '127.0.0.1', port: 8081 }, start)
        : tls.connect({ host: '127.0.0.1', port: 8443, ca }, start)
      const timer = global.setTimeout(() => { resolve(false); socket.destroy() }, 20_000)
      socket.on('data', () => {})
      socket.on('error', () => {})
      socket.on('close', () => { clearTimeout(timer); resolve(true) })
    })
    assert.equal(closed, !vulnerable)
  })

  test('A8: one account uploads without end', async () => {
    const bob = await person('bob')
    const codes = []
    for (let i = 0; i < 35; i++) {
      await bob.go('/api/csrf')
      const form = new FormData()
      form.append('file', new Blob(['x']), 'x.jsp')
      const response = await bob.go('/api/documents',
        { method: 'POST', headers: { 'X-XSRF-TOKEN': bob.jar.get('XSRF-TOKEN') ?? '' }, body: form })
      codes.push(response.status)
    }
    assert.equal(codes.includes(429), !vulnerable, `${codes}`)
  })

  // Last, because it uses up this address's allowance for a moment
  test('A8: flood the server from one address', async () => {
    const codes = await Promise.all(Array.from({ length: 300 }, async () => {
      const response = await fetch(`${base}/api/products`)
      await response.arrayBuffer()
      return response.status
    }))
    assert.equal(codes.includes(429), !vulnerable, `${codes.filter((c) => c !== 200).length} refused`)
    await sleep(3000)
    assert.equal((await fetch(`${base}/api/health`)).status, 200)
  })
}
