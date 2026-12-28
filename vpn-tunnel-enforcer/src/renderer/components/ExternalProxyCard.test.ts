import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createElement } from 'react'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '../i18n'
import { MASCOT_EVENT } from '../swiss/useMascot'
import { useAppStore } from '../store'
import {
  ExternalProxyCard,
  EXTERNAL_PROXY_HEALTHY_REFRESH_INTERVAL_MS,
  EXTERNAL_PROXY_IDLE_REFRESH_INTERVAL_MS,
  EXTERNAL_PROXY_UNSTABLE_REFRESH_INTERVAL_MS,
  externalProxyRefreshIntervalMs
} from './ExternalProxyCard'
import type { ExternalProxyInstanceStatus, ExternalProxyStatus } from '../../shared/ipc-types'

function statusFor(instances: ExternalProxyInstanceStatus[]): ExternalProxyStatus {
  return { instances } as ExternalProxyStatus
}

function instanceFor(overrides: Partial<ExternalProxyInstanceStatus>): ExternalProxyInstanceStatus {
  return {
    slot: 1,
    running: true,
    processRunning: true,
    ready: true,
    health: 'healthy',
    state: 'healthy',
    generation: 1,
    egressIp: '203.0.113.10',
    latencyMs: 50,
    lastCheckedAt: Date.now(),
    lastSuccessAt: Date.now(),
    egressCheckedAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    lastError: null,
    lastErrorAt: null,
    degradationReason: null,
    consecutiveFailures: 0,
    nextCheckAt: new Date().toISOString(),
    lastRotateReason: null,
    autoDisabled: false,
    host: '127.0.0.1',
    port: 17990,
    proxyUrl: 'socks5://127.0.0.1:17990',
    profileId: 'profile-1',
    profileName: 'profile-1',
    country: 'DE',
    pid: 1234,
    startedAt: new Date().toISOString(),
    ...overrides
  }
}

describe('external proxy UI refresh policy', () => {
  it('backs off while no proxy instance is running', () => {
    expect(externalProxyRefreshIntervalMs(statusFor([]))).toBe(EXTERNAL_PROXY_IDLE_REFRESH_INTERVAL_MS)
  })

  it('keeps healthy running routes visibly fresh without polling every five seconds', () => {
    expect(externalProxyRefreshIntervalMs(statusFor([instanceFor({})]))).toBe(EXTERNAL_PROXY_HEALTHY_REFRESH_INTERVAL_MS)
  })

  it('refreshes a starting or unhealthy route more quickly', () => {
    expect(externalProxyRefreshIntervalMs(statusFor([
      instanceFor({ ready: false, health: 'starting', state: 'starting' })
    ]))).toBe(EXTERNAL_PROXY_UNSTABLE_REFRESH_INTERVAL_MS)
  })

  it('keeps disabled routes on the slower health refresh cadence', () => {
    expect(externalProxyRefreshIntervalMs(statusFor([
      instanceFor({ processRunning: false, running: false, autoDisabled: true, health: 'failed', state: 'failed' })
    ]))).toBe(EXTERNAL_PROXY_HEALTHY_REFRESH_INTERVAL_MS)
  })
})

// AT-09-008/009/011: exercise the actual picker and announcements, not TSX spelling.
describe('external proxy dashboard', () => {
  const toast = vi.fn()
  const mascot = vi.fn((e: Event) => (e as CustomEvent).detail)
  const original = useAppStore.getState()
  const proxy = instanceFor({ slot: 2 })
  const active = statusFor([proxy])
  const stopped = statusFor([])
  const api = {
    externalProxyStatus: vi.fn(async () => active),
    externalProxyList: vi.fn(async () => [
      { id: 'busy', name: 'VPN', protocol: 'socks', selectedForVpn: true },
      { id: 'a', name: 'Alpha', protocol: 'socks' },
      { id: 'b', name: 'Beta', protocol: 'socks' }
    ]),
    externalProxyStart: vi.fn(),
    externalProxyStop: vi.fn(),
    externalProxyStopAll: vi.fn()
  }

  beforeEach(async () => {
    await i18n.changeLanguage('ru')
    useAppStore.setState({ addGlobalToast: toast, addLog: vi.fn() })
    vi.stubGlobal('electronAPI', api)
    window.addEventListener(MASCOT_EVENT, mascot)
  })
  afterEach(() => {
    cleanup()
    window.removeEventListener(MASCOT_EVENT, mascot)
    vi.unstubAllGlobals()
    vi.clearAllMocks()
    useAppStore.setState(original)
  })

  it('skips the current VPN and starts the keyboard-selected profile in the first free slot', async () => {
    api.externalProxyStart.mockResolvedValueOnce(active)
    render(createElement(ExternalProxyCard))
    await screen.findByText(/Alpha/)
    const picker = screen.getByRole('combobox', { name: 'Сервер для нового прокси' })
    fireEvent.click(picker)
    fireEvent.keyDown(picker, { key: 'End' })
    fireEvent.keyDown(picker, { key: 'Enter' })
    fireEvent.click(screen.getByRole('button', { name: 'Запустить прокси' }))
    await waitFor(() => expect(api.externalProxyStart).toHaveBeenCalledWith({ slot: 1, profileId: 'b' }))
  })

  it('does not announce a failed stop or remove the still-running proxy', async () => {
    api.externalProxyStop.mockRejectedValueOnce(new Error('lease active'))
    render(createElement(ExternalProxyCard))
    fireEvent.click(await screen.findByRole('button', { name: 'Остановить прокси 2' }))
    await screen.findByText('lease active')
    expect(mascot).not.toHaveBeenCalled()
    expect(screen.getByText('profile-1')).toBeTruthy()
  })

  it('announces a confirmed stop of just the selected slot', async () => {
    api.externalProxyStop.mockResolvedValueOnce(stopped)
    api.externalProxyStatus.mockResolvedValueOnce(active).mockResolvedValueOnce(stopped)
    render(createElement(ExternalProxyCard))
    fireEvent.click(await screen.findByRole('button', { name: 'Остановить прокси 2' }))
    await screen.findByText('Ни одного прокси не запущено.')
    expect(api.externalProxyStop).toHaveBeenCalledWith(2)
    expect(mascot.mock.results.map(r => r.value)).toEqual(['proxy-stop'])
  })

  it('does not report all stopped when the returned snapshot still has an active proxy', async () => {
    api.externalProxyStopAll.mockResolvedValueOnce(active)
    render(createElement(ExternalProxyCard))
    await screen.findByText('profile-1')
    fireEvent.click(screen.getByTitle('Остановить все внешние прокси'))
    await waitFor(() => expect(toast).toHaveBeenCalled())
    expect(toast.mock.calls[0][0]).toBe('error')
    expect(mascot).not.toHaveBeenCalled()
  })

  it('reports stop-all only after confirmation and makes released profiles available again', async () => {
    api.externalProxyStatus.mockResolvedValueOnce(active).mockResolvedValueOnce(stopped)
    api.externalProxyList.mockResolvedValueOnce([])
    api.externalProxyStopAll.mockResolvedValueOnce(stopped)
    render(createElement(ExternalProxyCard))
    await screen.findByText('profile-1')
    const stopAll = screen.getByTitle('Остановить все внешние прокси') as HTMLButtonElement
    fireEvent.click(stopAll)
    await screen.findByText(/Alpha/)
    expect(api.externalProxyStopAll).toHaveBeenCalledTimes(1)
    expect(stopAll.disabled).toBe(true)
    expect(mascot.mock.results.map(r => r.value)).toEqual(['proxy-stop-all'])
  })

  it('exposes automatic disablement visibly, retains the reason and disables stop-all', async () => {
    await i18n.changeLanguage('en')
    api.externalProxyStatus.mockResolvedValueOnce(statusFor([instanceFor({
      processRunning: false, running: false, autoDisabled: true, health: 'failed', lastError: 'transport failed'
    })]))
    render(createElement(ExternalProxyCard))
    await screen.findByText('profile-1')
    expect(screen.getByText('Auto-disabled')).toBeTruthy()
    expect(screen.getByRole('img', { name: 'Auto-disabled' }).title).toContain('transport failed')
    expect((screen.getByRole('button', { name: 'Stop all' }) as HTMLButtonElement).disabled).toBe(true)
  })
})

describe('explicit external proxy assignment', () => {
  const serversSource = readFileSync(join(process.cwd(), 'src', 'renderer', 'pages', 'Servers.tsx'), 'utf8')

  it('starts exactly one selected server from its row action', () => {
    expect(serversSource).toContain('externalProxyStartProfiles([profile.id])')
    // The action is now a labelled entry in the row's overflow menu rather than
    // an unlabelled ghost icon whose only description was a title attribute.
    expect(serversSource).toContain("t('servers.startAsProxy', 'Запустить как внешний прокси')")
  })

  it('separates removed subscription servers and excludes them from group proxy starts', () => {
    expect(serversSource).toContain("t('servers.groups.removedServers')")
    expect(serversSource).toContain('profile.removedFromSubscriptionAt')
    expect(serversSource).toContain('externalProxyStartProfiles(availableProfiles.map')
    expect(serversSource).toContain('startingProxy || isActive || staleFromSub')
  })
})

describe('dashboard rendering regressions', () => {
  const source = readFileSync(join(process.cwd(), 'src', 'renderer', 'pages', 'Dashboard.tsx'), 'utf8')

  it('keeps the uptime timer inside a dedicated child instead of rerendering Dashboard every second', () => {
    const dashboardStart = source.indexOf('export function Dashboard')
    const dashboardSource = source.slice(dashboardStart)

    expect(source).toContain('function UptimeLabel')
    expect(dashboardSource).toContain('<UptimeLabel startedAt={tunStartedAt} />')
    expect(dashboardSource).not.toContain('const [now, setNow]')
  })

  it('uses a one-shot connected state animation rather than an infinite pulse', () => {
    expect(source).toContain("transition={{ duration: 0.6, ease: 'easeOut' }}")
    expect(source).not.toContain("duration: 2, repeat: Infinity, ease: 'easeOut'")
  })
})
