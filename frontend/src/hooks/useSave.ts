import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { errorMessage } from '@/api'

/** Runs changes one at a time, refreshes the given queries after each, and keeps the last error. */
export function useSave(...queryKeys: string[]) {
  const cache = useQueryClient()
  const [error, setError] = useState('')
  const mutation = useMutation({
    mutationFn: (action: () => Promise<unknown>) => action(),
    onMutate: () => setError(''),
    onError: err => setError(errorMessage(err, 'Unable to save this change.')),
    onSettled: () => Promise.all(queryKeys.map(key => cache.invalidateQueries({ queryKey: [key] }))),
  })
  return { save: mutation.mutate, busy: mutation.isPending, error, clearError: () => setError('') }
}
