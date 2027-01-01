import { Link } from 'react-router-dom'
import { AuthLayout } from '@/components/AuthLayout'

export function NotFoundPage() {
  return <AuthLayout dial={4} title="Page not found" description="There is nothing at this address.">
    <Link to="/" className="btn btn-primary">Back to vault</Link>
  </AuthLayout>
}
