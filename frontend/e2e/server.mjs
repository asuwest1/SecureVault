// Starts an empty SecureVault for the Playwright tests: SQL Server in Docker, and the published
// application serving the built web client, set up as INSTALL.md does (Production mode, and a
// database login with least privilege). Needs Docker and the .NET SDK. Nothing is kept.
import { spawn, execFileSync } from 'node:child_process'
import { generateKeyPairSync, randomBytes } from 'node:crypto'
import { cpSync, mkdirSync, openSync, rmSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const frontend = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const repo = path.resolve(frontend, '..')
const tmp = path.join(frontend, 'e2e', '.tmp')
const published = path.join(tmp, 'app')
const port = process.env.E2E_PORT ?? '5080'
const container = `securevault-e2e-sql-${port}`
const sqlcmd = ['/opt/mssql-tools18/bin/sqlcmd', '-C', '-b', '-S', 'localhost', '-U', 'sa']
const password = () => `Aa1!${randomBytes(18).toString('hex')}`

let api
const removeContainer = () => {
  try { execFileSync('docker', ['rm', '-f', '-v', container], { stdio: 'ignore' }) } catch { /* not there */ }
}
const stop = code => {
  api?.kill()
  removeContainer()
  process.exit(code)
}
process.on('SIGTERM', () => stop(0))
process.on('SIGINT', () => stop(0))

function run(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], ...options })
    let output = ''
    child.stdout.on('data', d => { output += d })
    child.stderr.on('data', d => { output += d })
    child.on('error', reject)
    child.on('close', code => code === 0 ? resolve(output.trim())
      : reject(new Error(`${command} ${args[0]} failed (${code}):\n${output}`)))
  })
}

async function startDatabase(saPassword) {
  removeContainer()
  await run('docker', ['run', '-d', '--rm', '--name', container, '-p', '127.0.0.1::1433',
    '-e', 'ACCEPT_EULA=Y', '-e', 'MSSQL_PID=Developer', '-e', 'MSSQL_SA_PASSWORD', '-e', 'SQLCMDPASSWORD',
    'mcr.microsoft.com/mssql/server:2022-latest'],
  { env: { ...process.env, MSSQL_SA_PASSWORD: saPassword, SQLCMDPASSWORD: saPassword } })
  const address = (await run('docker', ['port', container, '1433/tcp'])).split('\n')[0]
  for (let attempt = 1; ; attempt++) {
    try {
      await run('docker', ['exec', container, ...sqlcmd, '-Q', 'SELECT 1'])
      return address.replace(':', ',')
    } catch (error) {
      if (attempt === 90) throw error
      await sleep(1000)
    }
  }
}

async function build() {
  const vite = path.join(frontend, 'node_modules', 'vite', 'bin', 'vite.js')
  const client = path.join(tmp, 'client')
  await Promise.all([
    // Not Release: that runs "npm ci" here, which deletes the packages Playwright is running from
    run('dotnet', ['publish', path.join(repo, 'src', 'SecureVault.Api', 'SecureVault.Api.csproj'), '-c', 'Debug', '-o', published]),
    run(process.execPath, [vite, 'build', '--outDir', client], { cwd: frontend }),
  ])
  cpSync(client, path.join(published, 'wwwroot'), { recursive: true })
}

async function main() {
  for (const folder of ['app', 'client', 'keys']) rmSync(path.join(tmp, folder), { recursive: true, force: true })
  mkdirSync(path.join(tmp, 'keys'), { recursive: true })

  const keyFile = path.join(tmp, 'keys', 'mek.bin')
  const jwtFile = path.join(tmp, 'keys', 'jwt.pem')
  writeFileSync(keyFile, randomBytes(32), { mode: 0o600 })
  writeFileSync(jwtFile, generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
    .export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })

  console.log('Building SecureVault and starting SQL Server...')
  const saPassword = password()
  const appPassword = password()
  const [server] = await Promise.all([startDatabase(saPassword), build()])
  const connection = (user, pass) =>
    `Server=${server};Database=securevault;User Id=${user};Password=${pass};TrustServerCertificate=True;Encrypt=True;MultipleActiveResultSets=True`

  const dll = path.join(published, 'SecureVault.Api.dll')
  console.log('Creating the database...')
  await run('dotnet', [dll, 'migrate'], {
    cwd: published, env: { ...process.env, SECUREVAULT_ADMIN_CONNECTION: connection('sa', saPassword) },
  })
  await run('docker', ['cp', path.join(repo, 'scripts', 'db-setup.sql'), `${container}:/tmp/db-setup.sql`])
  await run('docker', ['exec', container, ...sqlcmd, '-i', '/tmp/db-setup.sql',
    '-v', 'DbName=securevault', 'AppLogin=securevault_app', `AppPassword=${appPassword}`])

  const log = openSync(path.join(tmp, 'api.log'), 'w')
  api = spawn('dotnet', [dll], {
    cwd: published,
    stdio: ['ignore', log, log],
    env: {
      ...process.env,
      ASPNETCORE_ENVIRONMENT: 'Production',
      ASPNETCORE_URLS: `http://localhost:${port}`,
      ConnectionStrings__Default: connection('securevault_app', appPassword),
      SECUREVAULT_KEY_FILE: keyFile,
      Auth__JwtSigningKeyPath: jwtFile,
      Auth__Mode: 'local',
    },
  })
  api.on('exit', code => {
    console.error(`The API stopped (${code}). See ${path.join(tmp, 'api.log')}`)
    stop(1)
  })
  console.log('SecureVault is starting.')
}

main().catch(error => {
  console.error(error.message)
  stop(1)
})
