// Fixture: review text rendered as raw HTML, with no sanitizer in the path.
export function ReviewBody({ html }: { html: string }) {
  return <div className="review" dangerouslySetInnerHTML={{ __html: html }} />
}
