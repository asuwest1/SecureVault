export function ErrorBanner({ message }: { message: string }) {
  if (!message) return null
  return <p role="alert" className="notice notice-error">{message}</p>
}
