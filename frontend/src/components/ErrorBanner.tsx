export function ErrorBanner({ message }: { message: string }) {
  if (!message) return null
  return <p role="alert" className="p-3 rounded bg-destructive/10 text-destructive text-sm">{message}</p>
}
