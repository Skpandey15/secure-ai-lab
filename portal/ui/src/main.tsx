import { StrictMode, useCallback, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Reason } from './Reason'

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
  const token = document.cookie.split('; ').find((c) => c.startsWith('XSRF-TOKEN='))?.split('=')[1] ?? ''
  return fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-XSRF-TOKEN': decodeURIComponent(token) },
    body: body === undefined ? undefined : JSON.stringify(body),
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
      {me?.support && <Support />}
    </main>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
