/** The customer's own words, shown to support staff. */
export function Reason({ text, unsafe }: { text: string; unsafe: boolean }) {
  // DELIBERATELY INSECURE (B1): in the vulnerable build the text is treated as HTML
  if (unsafe) return <em dangerouslySetInnerHTML={{ __html: text }} />
  return <em>{text}</em>
}
