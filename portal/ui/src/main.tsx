import { StrictMode, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'

type Product = { id: number; name: string; price: number }

function App() {
  const [query, setQuery] = useState('')
  const [products, setProducts] = useState<Product[]>([])
  const [error, setError] = useState('')

  useEffect(() => {
    const abort = new AbortController()
    fetch(`/api/products?${new URLSearchParams({ q: query })}`, { signal: abort.signal })
      .then((response) => {
        if (!response.ok) throw new Error('Search failed')
        return response.json()
      })
      .then((found: Product[]) => {
        setProducts(found)
        setError('')
      })
      .catch((e: Error) => {
        if (e.name !== 'AbortError') setError(e.message)
      })
    return () => abort.abort()
  }, [query])

  // React escapes every value below. Never use dangerouslySetInnerHTML with server data.
  return (
    <main>
      <h1>Order support portal</h1>
      <label>
        Search products <input value={query} maxLength={100} onChange={(e) => setQuery(e.target.value)} />
      </label>
      {error && <p role="alert">{error}</p>}
      <ul>
        {products.map((p) => (
          <li key={p.id}>
            {p.name}: ${Number(p.price).toFixed(2)}
          </li>
        ))}
      </ul>
    </main>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
