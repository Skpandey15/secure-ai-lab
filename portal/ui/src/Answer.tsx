/** A model reply. It is untrusted text. */
export function Answer({ text, unsafe }: { text: string; unsafe: boolean }) {
  // DELIBERATELY INSECURE (AI5, B7): turns Markdown images into real ones, so a reply can call another server
  if (unsafe) {
    const html = text.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, '<img alt="$1" src="$2">')
    return <span dangerouslySetInnerHTML={{ __html: html }} />
  }
  return <span>{text}</span>
}
