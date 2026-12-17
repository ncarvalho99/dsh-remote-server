// Compatibility verification suite for ds-harness-remote@0.6.11 against custom dsh-remote-server.
// Exercises dual-host isolation (DSH_REMOTE_STORAGE_DIR), routing 404 fallback, host switching,
// bounded session/follow streaming + cancellation, token refresh rotation/grace, register-owned-role,
// peer/device revocation (4004), negative security gates, and recoveryTickets resumption.
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { closeSync, mkdtempSync, mkdirSync, openSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const pkg = process.env.DSH_REMOTE_PKG
const python = process.env.RELAY_PYTHON ?? 'python'
if (!pkg) throw new Error('Set DSH_REMOTE_PKG to the ds-harness-remote@0.6.11 package directory.')

if (process.env.DSH_HOME_PACKAGES) {
  const { register } = await import('node:module')
  const base = pathToFileURL(join(process.env.DSH_HOME_PACKAGES, 'noop.js')).href
  register('data:text/javascript,' + encodeURIComponent(`export async function resolve(s, c, n) {
    try { return await n(s, c) } catch (e) { if (s.startsWith('@deepseek-ai/')) return n(s, { ...c, parentURL: ${JSON.stringify(base)} }); throw e }
  }`))
}

const remote = await import(pathToFileURL(join(pkg, 'dist', 'index.js')).href)
const {
  HostPluginRuntime,
  ClientModeRuntime,
  ClientServerApi,
  IdentityStore,
  ServerCredentialStore,
  prepareDefaultIdentityDirectory,
  serverStorageDirectory,
  resolveConfig,
} = remote

const EMAIL = 'compat-0611@example.invalid'
const PASSWORD = 'compat-0611-password'
const tmp = mkdtempSync(join(tmpdir(), 'dsh-compat-0611-'))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const logs = []
const makeLogger = (name) => Object.fromEntries(['debug', 'info', 'warn', 'error'].map((lvl) => [
  lvl,
  (message, fields) => logs.push(`${name} ${lvl} ${message} ${fields ? JSON.stringify(fields) : ''}`),
]))

async function freePort() {
  return new Promise((res) => {
    const s = createServer().listen(0, '127.0.0.1', () => {
      const p = s.address().port
      s.close(() => res(p))
    })
  })
}

async function waitFor(label, predicate, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (await predicate()) return
    await sleep(150)
  }
  throw new Error(`timed out waiting for ${label}`)
}

async function wsJsonTest(url, sendFrame) {
  return new Promise((resolvePromise, reject) => {
    const ws = new WebSocket(url)
    let firstMsg
    let settled = false
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true
        try { ws.close() } catch {}
        reject(new Error('wsJsonTest timed out'))
      }
    }, 10000)
    ws.addEventListener('open', () => ws.send(JSON.stringify(sendFrame)))
    ws.addEventListener('message', (ev) => { firstMsg = JSON.parse(String(ev.data)) })
    ws.addEventListener('close', (ev) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise({ firstMsg, closeEvent: { code: ev.code, reason: ev.reason } })
    })
    ws.addEventListener('error', () => {
      // close follows on WS rejection
    })
  })
}

const env = { ...process.env, DSH_REMOTE_DB: join(tmp, 'relay.sqlite3'), DSH_REMOTE_TOKEN_PEPPER: `compat-${Date.now()}` }
delete env.DSH_REMOTE_PUBLIC_URL
const init = spawnSync(python, ['init_user.py', EMAIL, PASSWORD], { cwd: root, env })
if (init.status !== 0) throw new Error(`init_user failed: ${init.stderr}`)

const port = await freePort()
const relayLog = join(tmp, 'relay.log')
const relayLogFd = openSync(relayLog, 'w')
const relay = spawn(python, ['-m', 'uvicorn', 'app:app', '--host', '127.0.0.1', '--port', String(port)], {
  cwd: root,
  env,
  stdio: ['ignore', relayLogFd, relayLogFd],
})
const serverUrl = `http://127.0.0.1:${port}`
const wsUrl = `ws://127.0.0.1:${port}`
const relayText = () => readFileSync(relayLog, 'utf8')

let hostA, hostB, client
let failed = false

try {
  await waitFor('relay health', async () => (await fetch(`${serverUrl}/health`).catch(() => undefined))?.ok)

  const homeDir = join(tmp, 'home')
  const dshHome = join(homeDir, '.dsh')
  const reaStorageDir = join(dshHome, 'ds-harness-remote-profiles', 'rea-engineering')
  mkdirSync(dshHome, { recursive: true })

  const stdEnv = { DSH_HOME: dshHome }
  const reaEnv = { DSH_HOME: dshHome, DSH_REMOTE_STORAGE_DIR: reaStorageDir }
  const stdRoot = await prepareDefaultIdentityDirectory({ env: stdEnv, homeDirectory: homeDir })
  const reaRoot = await prepareDefaultIdentityDirectory({ env: reaEnv, homeDirectory: homeDir })
  assert.notEqual(stdRoot, reaRoot, 'Host A and Host B roots must differ')

  const hostAIds = new IdentityStore({ directory: serverStorageDirectory(stdRoot, serverUrl, 'host'), role: 'host', env: stdEnv, homeDirectory: homeDir })
  const hostBIds = new IdentityStore({ directory: serverStorageDirectory(reaRoot, serverUrl, 'host'), role: 'host', env: reaEnv, homeDirectory: homeDir })

  const followAttempts = []
  let streamAbortedOnHostB = false
  const makeHostGateway = (label) => ({
    supportsCarrier: true,
    async invoke() { return { ok: false, error: { code: 'UNAVAILABLE', message: `host-${label}-stub`, details: {} } } },
    async dispatch(endpoint, payload) {
      if (endpoint === 'session/list' && payload?.args?.__remoteCapabilityProbe) {
        return { ok: false, error: { code: 'gateway/arguments-invalid', message: 'compat probe', details: {} } }
      }
      if (endpoint === 'commands/list') {
        return { ok: true, value: { host: label, items: [] } }
      }
      return { ok: false, error: { code: 'UNAVAILABLE', message: `unhandled ${endpoint}`, details: {} } }
    },
    async open(endpoint, payload, signal) {
      if (endpoint === '$events') {
        return (async function* () { yield { type: 'ready' } })()
      }
      if (endpoint === 'session/follow' && label === 'B') {
        const maxMessages = payload?.args?.request?.maxMessages
        followAttempts.push(maxMessages)
        return (async function* () {
          if (maxMessages === undefined || maxMessages > 25) {
            yield { type: 'snapshot', hasMore: true, content: 'S'.repeat(3_200_000) }
            return
          }
          yield { type: 'snapshot', hasMore: false, content: 'bounded-ok' }
          yield { type: 'event', seq: 77 }
          await new Promise((_, reject) => {
            if (signal.aborted) {
              streamAbortedOnHostB = true
              reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))
              return
            }
            signal.addEventListener('abort', () => {
              streamAbortedOnHostB = true
              reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))
            }, { once: true })
          })
        })()
      }
      return (async function* () {})()
    },
  })

  const configA = resolveConfig({ serverUrl, deviceName: 'Workstation-A', forceRelay: true, logLevel: 'debug', codex: { enabled: false }, acp: { enabled: false } }, {})
  const configB = resolveConfig({
    serverUrl, deviceName: 'Workstation-A - REA', forceRelay: true, logLevel: 'debug',
    terminal: { enabled: false }, codex: { enabled: false }, cursor: { enabled: false }, acp: { enabled: false },
    hostControl: { enabled: true }, remoteTools: { enabled: true }, modelShare: { enabled: false },
  }, {})

  hostA = new HostPluginRuntime(configA, hostAIds, makeLogger('hostA'), makeHostGateway('A'))
  hostA.setHarnessVersion?.('0.3.0-rc.4')
  hostB = new HostPluginRuntime(configB, hostBIds, makeLogger('hostB'), makeHostGateway('B'))
  hostB.setHarnessVersion?.('0.3.0-rc.4')

  await hostA.start()
  await hostB.start()
  await hostA.authorizeHostWithAccount(EMAIL, PASSWORD)
  await hostB.authorizeHostWithAccount(EMAIL, PASSWORD)

  const idA = await hostAIds.loadOrCreate('Workstation-A')
  const idB = await hostBIds.loadOrCreate('Workstation-A - REA')
  assert.notEqual(idA.deviceId, idB.deviceId)
  assert.notEqual(idA.publicKey, idB.publicKey)

  await waitFor('both hosts online', () => {
    const t = relayText()
    return t.includes(`host ${idA.deviceId.slice(0, 8)} online`) && t.includes(`host ${idB.deviceId.slice(0, 8)} online`)
  })
  assert.ok(!logs.some((l) => l.includes('CONNECTION_REPLACED') || l.includes('SERVER_CREDENTIALS_BUSY')))
  console.log('PASS 1: Dual simultaneous Hosts online with isolated identities, no CONNECTION_REPLACED / SERVER_CREDENTIALS_BUSY')

  const clientDir = join(tmp, 'client')
  const clientIds = new IdentityStore({ directory: clientDir })
  const clientCreds = new ServerCredentialStore(join(tmp, 'client-creds'))
  const clientServer = new ClientServerApi(serverUrl, clientCreds)
  const gatewayStub = {
    async invoke() { return { ok: false, error: { code: 'UNAVAILABLE', message: 'client stub', details: {} } } },
    async dispatchRpc() { return { ok: false, error: { code: 'UNAVAILABLE', message: 'client stub', details: {} } } },
    async openWireStream() { return (async function* () {})() },
  }
  const clientHostStub = {
    localHarnessVersion: () => '0.3.0-rc.4',
    hostStatus: () => ({ configured: false, online: false, reconnecting: false, authorized: false, pairingHostOnly: false }),
    hasUsableStoredAuthorization: async () => false,
    hasStoredAuthorization: async () => false,
    clearHostAuthorization: async () => {},
  }
  client = new ClientModeRuntime(configA, clientIds, clientServer, gatewayStub, makeLogger('client'), clientHostStub)
  await client.start()
  await client.authorizeClientWithAccount(EMAIL, PASSWORD)
  const idC = await clientIds.loadOrCreate('CompatClient')

  const list = await client.devices()
  const devA = list.find((d) => d.deviceId === idA.deviceId)
  const devB = list.find((d) => d.deviceId === idB.deviceId)
  assert.ok(devA?.online && devA.name === 'Workstation-A', `Host A missing/offline: ${JSON.stringify(devA)}`)
  assert.ok(devB?.online && devB.name === 'Workstation-A - REA', `Host B missing/offline: ${JSON.stringify(devB)}`)
  console.log('PASS 2: Client discovered both simultaneous Hosts with exact device names')

  await client.setMode('remote', idA.deviceId)
  await waitFor('client connected to Host A', () => client.status().connected && client.activeRemote()?.target?.deviceId === idA.deviceId, 45000)
  const rpcA = await client.remoteTypertGateway(client.activeRemote()).dispatch('commands/list', { args: {} }, AbortSignal.timeout(5000))
  assert.equal(rpcA.ok, true)
  assert.equal(rpcA.value.host, 'A')

  await client.setMode('remote', idB.deviceId)
  await waitFor('client connected to Host B', () => client.status().connected && client.activeRemote()?.target?.deviceId === idB.deviceId, 45000)
  const rpcB = await client.remoteTypertGateway(client.activeRemote()).dispatch('commands/list', { args: {} }, AbortSignal.timeout(5000))
  assert.equal(rpcB.ok, true)
  assert.equal(rpcB.value.host, 'B')
  assert.equal(hostA.hostStatus().online, true, 'Host A must stay online when switching client to Host B')
  assert.ok(relayText().includes('"GET /api/v1/routing/host HTTP/1.1" 404'))
  assert.ok(relayText().includes(`/api/v1/routing/hosts/${idA.deviceId}`))
  console.log('PASS 3: Routing 404 fallback, independent Host A -> Host B switch, Host A stays online')

  // Bounded session/follow streaming + cancellation over Host B relay
  const ac = new AbortController()
  const stream = await client.remoteTypertGateway(client.activeRemote()).open(
    'session/follow',
    { args: { request: { address: { kind: 'session', sessionId: 's-compat' }, assistantStream: true, turnWindow: { minMessages: 10, minTurns: 3 } } } },
    ac.signal
  )
  const received = []
  for await (const item of stream) {
    received.push(item)
    if (received.length >= 2) ac.abort()
  }
  assert.deepEqual(followAttempts, [undefined, 25], `Expected snapshot halving attempts [undefined, 25], got ${JSON.stringify(followAttempts)}`)
  assert.equal(received[0].content, 'bounded-ok')
  assert.equal(received[1].seq, 77)
  await waitFor('Host B observed stream abort', () => streamAbortedOnHostB, 10000)
  console.log('PASS 4: Bounded session/follow (>3MB halved), streaming delivery, and AbortSignal cancellation')

  // Reconnect & session resumption with recoveryTickets on Host B
  hostB.serverConnection.socket?.close(1000, 'compat-0611 control drop')
  await waitFor('Host B recovery hello', () => relayText().includes('recovered=1)'), 45000)
  assert.ok(!/control closed|reconnected without it/.test(relayText()), 'tunnel must survive Host B control drop via recoveryTickets')
  const rpcBAfter = await client.remoteTypertGateway(client.activeRemote()).dispatch('commands/list', { args: {} }, AbortSignal.timeout(5000))
  assert.equal(rpcBAfter.ok, true)
  assert.equal(rpcBAfter.value.host, 'B')
  console.log('PASS 5: Tunnel survived Host B control drop and resumed via recoveryTickets')

  // HTTP / Auth checks: refresh rotation & grace, register-owned-role, revocation (4004), negative gates
  const loginRes = await fetch(`${serverUrl}/api/v1/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
  })
  assert.equal(loginRes.status, 200)
  const acctToken = (await loginRes.json()).token

  const tempDev = {
    deviceId: '0195a000-0000-7000-8000-000000000001',
    name: 'compat-temp-host',
    role: 'host',
    platform: 'linux',
    identityKey: Buffer.alloc(32, 7).toString('base64url'),
    clientVersion: '0.6.11',
  }
  const reg1 = await fetch(`${serverUrl}/api/v1/devices/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${acctToken}` },
    body: JSON.stringify({ v: 1, device: tempDev }),
  })
  assert.equal(reg1.status, 200)
  const tok1 = await reg1.json()

  // register-owned-role
  const ownedDev = {
    deviceId: '0195a000-0000-7000-8000-000000000002',
    name: 'compat-owned-role',
    role: 'client',
    platform: 'linux',
    identityKey: Buffer.alloc(32, 8).toString('base64url'),
    clientVersion: '0.6.11',
  }
  const regOwnedBadAuth = await fetch(`${serverUrl}/api/v1/devices/register-owned-role`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${acctToken}` },
    body: JSON.stringify({ v: 1, device: ownedDev }),
  })
  assert.equal(regOwnedBadAuth.status, 400, 'register-owned-role must reject account Bearer token')
  const regOwned = await fetch(`${serverUrl}/api/v1/devices/register-owned-role`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok1.accessToken}` },
    body: JSON.stringify({ v: 1, device: ownedDev }),
  })
  assert.equal(regOwned.status, 200)
  const ownedTok = await regOwned.json()
  assert.ok(typeof ownedTok.accessToken === 'string' && typeof ownedTok.refreshToken === 'string')

  // Refresh rotation & grace replay
  const ref1 = await fetch(`${serverUrl}/api/v1/auth/refresh`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ deviceId: tempDev.deviceId, refreshToken: tok1.refreshToken }),
  })
  assert.equal(ref1.status, 200)
  const tok2 = await ref1.json()
  assert.notEqual(tok2.refreshToken, tok1.refreshToken)
  const refGrace = await fetch(`${serverUrl}/api/v1/auth/refresh`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ deviceId: tempDev.deviceId, refreshToken: tok1.refreshToken }),
  })
  assert.equal(refGrace.status, 200, 'Previous refresh token must succeed inside grace window')
  assert.equal(hostA.hostStatus().online, true)
  assert.equal(hostB.hostStatus().online, true)
  console.log('PASS 6: register-owned-role + refresh rotation + grace window + concurrent host stability')

  // Self revocation & 4004 WS close
  const delRes = await fetch(`${serverUrl}/api/v1/devices/self`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${tok2.accessToken}` },
  })
  assert.ok(delRes.status === 200 || delRes.status === 204, `Unexpected DELETE status ${delRes.status}`)
  const postRevRefresh = await fetch(`${serverUrl}/api/v1/auth/refresh`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ deviceId: tempDev.deviceId, refreshToken: tok2.refreshToken }),
  })
  assert.equal(postRevRefresh.status, 403)
  assert.equal((await postRevRefresh.json()).error?.code, 'DEVICE_REVOKED')
  const revWs = await wsJsonTest(`${wsUrl}/ws/v1/connect`, {
    v: 1,
    id: crypto.randomUUID(),
    type: 'hello',
    timestamp: Date.now(),
    payload: { deviceId: tempDev.deviceId, accessToken: tok2.accessToken, protocols: [1], capabilities: ['transport.relay'] },
  })
  assert.equal(revWs.closeEvent.code, 4004, `Expected WS close 4004 on revoked device, got ${JSON.stringify(revWs)}`)

  // Peer revocation on Host A
  assert.ok(hostAIds.listTrustedPeers().some((p) => p.deviceId === idC.deviceId))
  const peerRevoked = await hostA.revokePeer(idC.deviceId)
  assert.equal(peerRevoked, true)
  assert.ok(!hostAIds.listTrustedPeers().some((p) => p.deviceId === idC.deviceId))

  // Negative gates: unauth, malformed, conflicting key
  const unauthRes = await fetch(`${serverUrl}/api/v1/devices`)
  assert.equal(unauthRes.status, 401)
  const malRes = await fetch(`${serverUrl}/api/v1/devices/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${acctToken}` },
    body: JSON.stringify({ v: 1, bogus: true }),
  })
  assert.ok(malRes.status === 400 || malRes.status === 422, `Expected 400/422, got ${malRes.status}`)
  const dupKeyRes = await fetch(`${serverUrl}/api/v1/devices/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${acctToken}` },
    body: JSON.stringify({
      v: 1,
      device: { ...ownedDev, identityKey: Buffer.alloc(32, 99).toString('base64url') },
    }),
  })
  assert.equal(dupKeyRes.status, 409, `Expected 409 rejection on conflicting identityKey, got ${dupKeyRes.status}`)
  console.log('PASS 7: Device revocation (403 DEVICE_REVOKED + WS 4004), Host peer revocation, unauth (401), malformed (422), and key-conflict rejection')

  assert.ok(!relayText().includes('Traceback'), 'Server log must contain no Python Tracebacks')
  console.log('ALL COMPAT 0.6.11 CHECKS PASSED')
} catch (err) {
  failed = true
  console.error('FAIL', err)
  console.error('--- relay log tail ---\n' + relayText().split('\n').filter((l) => !/GET \/health/.test(l)).slice(-80).join('\n'))
  console.error('--- runtime log tail ---\n' + logs.slice(-60).join('\n'))
} finally {
  await client?.close?.().catch?.(() => undefined)
  await hostA?.stop?.().catch?.(() => undefined)
  await hostB?.stop?.().catch?.(() => undefined)
  relay.kill()
  try { closeSync(relayLogFd) } catch {}
  await sleep(400)
  rmSync(tmp, { recursive: true, force: true, maxRetries: 5 })
}
if (failed) process.exit(1)
process.exit(0)
