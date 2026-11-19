import DOMPurify from 'dompurify'

// Fixture: the same raw HTML path as the vulnerable corpus, sanitized first.
export function ReviewBody({ html }: { html: string }) {
  const clean = DOMPurify.sanitize(html)
  return <div className="review" dangerouslySetInnerHTML={{ __html: clean }} />
}
