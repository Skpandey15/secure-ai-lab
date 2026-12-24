// Phase 3 attacks: script injection, framing, secrets in the bundle and talkative errors.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'

export function uiAttacks({ vulnerable, base, admin, root, customer, support }) {
  const PAYLOAD = '<img src=x onerror="alert(document.domain)">'
  let vite
  after(() => vite?.close())

  /** Renders the real React component that shows a customer's reason, using the tools already installed. */
  async function render(text) {
    const require = createRequire(`${root}/ui/package.json`)
    const load = (name) => import(pathToFileURL(require.resolve(name)).href)
    const { createServer } = await load('vite')
    vite ??= await createServer({ root: `${root}/ui`, logLevel: 'error', server: { middlewareMode: true, ws: false } })
    const { Reason } = await vite.ssrLoadModule('/src/Reason.tsx')
    const { createElement } = require('react')
    const { renderToStaticMarkup } = require('react-dom/server')
    return renderToStaticMarkup(createElement(Reason, { text, unsafe: vulnerable }))
  }

  /** Everything a visitor's browser can download from the site. */
  async function bundle() {
    const html = await (await fetch(base)).text()
    const path = html.match(/src="(\/assets\/[^"]+\.js)"/)[1]
    return {
      code: await (await fetch(`${base}${path}`)).text(),
      map: await (await fetch(`${base}${path}.map`)).text(),
    }
  }

  test('B1: store a script in the refund reason that support staff will read', async () => {
    admin('delete from refunds')
    const refund = await (await customer()).post('/api/refunds', { orderId: '101', amount: '40', reason: PAYLOAD })
    assert.equal(refund.status, 200)
    const [stored] = await (await (await support()).go('/api/support/refunds')).json()
    // Stored as typed: the defence is in how it is displayed
    assert.equal(stored.reason, PAYLOAD)
    const shown = await render(stored.reason)
    assert.equal(shown.includes('<img'), vulnerable, shown)
  })

  test('B1: the page policy would not stop an injected script', async () => {
    const policy = (await fetch(base)).headers.get('content-security-policy')
    if (vulnerable) assert.equal(policy, null)
    else {
      assert.match(policy, /default-src 'self'/)
      assert.doesNotMatch(policy, /unsafe-inline|unsafe-eval/)
    }
  })

  test('B5: put the portal in a frame on another site', async () => {
    for (const path of ['/', '/api/products']) {
      const { headers } = await fetch(`${base}${path}`)
      const framable = !headers.get('x-frame-options') && !headers.get('content-security-policy')?.includes("frame-ancestors 'none'")
      assert.equal(framable, vulnerable, path)
    }
  })

  test('B6: read a secret out of the JavaScript', async () => {
    const { code, map } = await bundle()
    assert.equal(code.includes('lab-fake-payment-key'), vulnerable)
    assert.equal(map.includes('"sourcesContent"'), vulnerable, 'source maps give away the original code')
  })

  test('A9: cause errors and read what they reveal', async () => {
    const attacks = vulnerable
      ? [await fetch(`${base}/api/products?q=%27`), await fetch(`${base}/api/orders/999`)]
      : await (async () => {
          const alice = await customer()
          return [
            await fetch(`${base}/api/products?sort=%27`),
            await alice.go('/api/orders/abc'),
            await alice.post('/api/refunds', { orderId: 'abc', amount: '1' }),
          ]
        })()
    for (const response of attacks) {
      const body = await response.text()
      assert.ok(response.status >= 400, body)
      assert.equal(/org\.springframework|java\.lang|"trace"|"exception"|select id/.test(body), vulnerable, body)
    }
  })

  test('A9: learn the server version from a header', async () => {
    const server = (await fetch(base)).headers.get('server')
    assert.equal(/\d/.test(server), vulnerable, server)
  })
}
