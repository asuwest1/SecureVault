/** Shows freshly issued recovery codes. The server cannot show them again. */
export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const download = () => {
    const text = ['SecureVault MFA recovery codes', 'Each code works once. Store them securely.', '', ...codes, ''].join('\r\n')
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'securevault-recovery-codes.txt'
    link.click()
    URL.revokeObjectURL(url)
  }

  return <section className="space-y-3 border border-border rounded p-4" aria-label="Recovery codes">
    <h3 className="font-semibold">Save your recovery codes</h3>
    <p>Use one of these to sign in if you lose your authenticator. Each works once, and they won't be shown again.</p>
    <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1 font-mono text-sm">{codes.map(code => <li key={code}>{code}</li>)}</ul>
    <div className="flex gap-2">
      <button onClick={download} className="border rounded p-2">Download</button>
      <button onClick={onDone} className="border rounded p-2">I've saved them</button>
    </div>
  </section>
}
