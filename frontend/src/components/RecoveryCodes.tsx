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

  return <section className="panel space-y-4 p-5" aria-label="Recovery codes">
    <h3 className="font-semibold">Save your recovery codes</h3>
    <p className="hint">Use one of these to sign in if you lose your authenticator. Each works once, and they won't be shown again.</p>
    <ul className="code grid grid-cols-[repeat(auto-fill,minmax(11rem,1fr))] gap-x-4 gap-y-1.5">{codes.map(code => <li key={code}>{code}</li>)}</ul>
    <div className="flex gap-2">
      <button onClick={download} className="btn">Download</button>
      <button onClick={onDone} className="btn btn-primary">I've saved them</button>
    </div>
  </section>
}
