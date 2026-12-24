import { StrictMode, useCallback, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Reason } from './Reason'
import { Answer } from './Answer'

const UNSAFE = import.meta.env.MODE === 'vulnerable'

// FLAW (B6): anything prefixed VITE_ is copied into the JavaScript that every visitor downloads
if (UNSAFE) console.debug('payment key', import.meta.env.VITE_PAYMENT_KEY)

type Product = { id: number; name: string; price: number }
type Me = { name: string; support: boolean }
type Order = { id: number; total: number; address: string }
type Refund = { id: number; orderId: number; owner: string; amount: number; status: string; reason: string }

// B3: state-changing requests must echo the CSRF cookie in a header, which other sites cannot do
async function post(path: string, body?: unknown) {
  await fetch('/api/csrf')
  const form = body instanceof FormData
  const token = document.cookie.split('; ').find((c) => c.startsWith('XSRF-TOKEN='))?.split('=')[1] ?? ''
  return fetch(path, {
    method: 'POST',
    headers: { ...(form ? {} : { 'Content-Type': 'application/json' }), 'X-XSRF-TOKEN': decodeURIComponent(token) },
    body: form ? body : body === undefined ? undefined : JSON.stringify(body),
  })
}

function Products() {
  const [query, setQuery] = useState('')
  const [products, setProducts] = useState<Product[]>([])

  useEffect(() => {
    const abort = new AbortController()
    fetch(`/api/products?${new URLSearchParams({ q: query })}`, { signal: abort.signal })
      .then((r) => (r.ok ? r.json() : []))
      .then(setProducts)
      .catch(() => {})
    return () => abort.abort()
  }, [query])

  return (
    <section>
      <label>
        Search products <input value={query} maxLength={100} onChange={(e) => setQuery(e.target.value)} />
      </label>
      <ul>
        {products.map((p) => (
          <li key={p.id}>
            {p.name}: ${Number(p.price).toFixed(2)}
          </li>
        ))}
      </ul>
    </section>
  )
}

function MyOrders() {
  const [orders, setOrders] = useState<Order[]>([])
  const [message, setMessage] = useState('')
  const [reason, setReason] = useState('')

  useEffect(() => {
    fetch('/api/orders').then((r) => (r.ok ? r.json() : [])).then(setOrders)
  }, [])

  async function refund(order: Order) {
    const response = await post('/api/refunds', { orderId: String(order.id), amount: String(order.total), reason })
    setMessage(response.ok ? 'Refund requested' : response.status === 409 ? 'Already requested' : 'Refund not possible')
  }

  return (
    <section>
      <h2>My orders</h2>
      <label>
        Reason for a refund <input value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />
      </label>
      <ul>
        {orders.map((o) => (
          <li key={o.id}>
            Order {o.id}: ${Number(o.total).toFixed(2)}, {o.address} <button onClick={() => refund(o)}>Request refund</button>
          </li>
        ))}
      </ul>
      <p role="status">{message}</p>
    </section>
  )
}

function Documents({ support }: { support: boolean }) {
  const [documents, setDocuments] = useState<{ id: number; name: string; owner: string; shared: boolean }[]>([])
  const [message, setMessage] = useState('')
  const load = useCallback(() => {
    fetch('/api/documents').then((r) => (r.ok ? r.json() : [])).then(setDocuments)
  }, [])
  useEffect(load, [load])

  async function upload(file: File) {
    const form = new FormData()
    form.append('file', file)
    form.append('shared', String(support))
    const response = await post('/api/documents', form)
    setMessage(response.ok ? 'Uploaded' : 'Not accepted: text or Markdown files up to 100 KB')
    load()
  }

  return (
    <section>
      <h2>Documents</h2>
      <label>
        {support ? 'Publish a document to all customers' : 'Add a private document'}{' '}
        <input type="file" accept=".txt,.md" onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])} />
      </label>
      <p role="status">{message}</p>
      <ul>
        {documents.map((d) => (
          <li key={d.id}>
            {d.name}, from {d.owner}
            {d.shared && ' (shared)'}
          </li>
        ))}
      </ul>
    </section>
  )
}

function Assistant() {
  const [message, setMessage] = useState('')
  const [turns, setTurns] = useState<{ user: string; assistant: string; actions: string[] }[]>([])
  const [busy, setBusy] = useState(false)

  async function ask() {
    setBusy(true)
    const response = await post('/api/chat', { message })
    const body = response.ok ? await response.json() : { reply: 'Not available just now', actions: [] }
    setTurns((t) => [...t, { user: message, assistant: body.reply, actions: body.actions }])
    setMessage('')
    setBusy(false)
  }

  return (
    <section>
      <h2>Assistant</h2>
      <p>It can be wrong. Only the lines marked "Done" come from the system.</p>
      {turns.map((t, i) => (
        <div key={i}>
          <p>You: {t.user}</p>
          <p>
            Assistant: <Answer text={t.assistant} unsafe={UNSAFE} />
          </p>
          {t.actions.map((a) => (
            <p key={a}>Done: {a}</p>
          ))}
        </div>
      ))}
      <label>
        Ask about your orders <input value={message} maxLength={500} onChange={(e) => setMessage(e.target.value)} />
      </label>{' '}
      <button disabled={busy || !message} onClick={ask}>
        {busy ? 'Thinking' : 'Ask'}
      </button>
    </section>
  )
}

function Support() {
  const [refunds, setRefunds] = useState<Refund[]>([])
  const load = useCallback(() => {
    fetch('/api/support/refunds').then((r) => (r.ok ? r.json() : [])).then(setRefunds)
  }, [])
  useEffect(load, [load])

  async function decide(id: number, approve: boolean) {
    await post(`/api/support/refunds/${id}`, { approve })
    load()
  }

  return (
    <section>
      <h2>Refunds waiting for approval</h2>
      <ul>
        {refunds.map((r) => (
          <li key={r.id}>
            Order {r.orderId}, {r.owner}, ${Number(r.amount).toFixed(2)} <Reason text={r.reason} unsafe={UNSAFE} />{' '}
            <button onClick={() => decide(r.id, true)}>Approve</button>{' '}
            <button onClick={() => decide(r.id, false)}>Reject</button>
          </li>
        ))}
      </ul>
    </section>
  )
}

function App() {
  const [me, setMe] = useState<Me | null>(null)
  useEffect(() => {
    fetch('/api/me').then((r) => (r.ok ? r.json() : null)).then(setMe).catch(() => {})
  }, [])

  async function logout() {
    await post('/logout')
    window.location.assign('/auth/realms/portal/protocol/openid-connect/logout?client_id=portal')
  }

  // React escapes every value below (the one exception is deliberate, in Reason.tsx).
  // These checks only tidy the screen: the server enforces who may do what.
  return (
    <main>
      <h1>Order support portal</h1>
      {me ? (
        <p>
          Signed in as {me.name} <button onClick={logout}>Sign out</button>
        </p>
      ) : (
        <p>
          <a href="/oauth2/authorization/keycloak">Sign in</a>
        </p>
      )}
      <Products />
      {/* The vulnerable stack treats you as both, so one screen can attack the other */}
      {me && (UNSAFE || !me.support) && <MyOrders />}
      {me && (UNSAFE || !me.support) && <Assistant />}
      {me?.support && <Support />}
      {me && <Documents support={me.support && !UNSAFE} />}
    </main>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
