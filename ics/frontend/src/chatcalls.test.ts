// templates/chat/calls.js (chat configuration revision 10, owner 2026-12-10): the Voice/Video call buttons that chat puts in Element's room
// header. The script runs here against a stand-in for Element 1.12's header markup (RoomHeader.tsx: avatar, the room name button
// .mx_RoomHeader_infoWrapper, then Element's own buttons as direct children) and its client objects (window.mxMatrixClientPeg,
// window.mxSdkContext), which is all it uses.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const SRC = readFileSync(resolve(process.cwd(), '../../blueprints/catalog/templates/chat/calls.js'), 'utf8')   // vitest runs from ics/frontend
const START = 'https://app.acme.example/meet/'
const ROOM_NAME = /^[abcdefghjkmnpqrstuvwxyz23456789]{4}-[abcdefghjkmnpqrstuvwxyz23456789]{4}-[abcdefghjkmnpqrstuvwxyz23456789]{4}$/

type Member = { userId: string, membership: string }
let members: Member[]
let sent: unknown[][]
let opened: string[]

function header() {
  const h = document.createElement('header')
  h.className = 'mx_RoomHeader light-panel'
  h.innerHTML = '<div class="avatar"><button type="button">A</button></div>' +
    '<button class="mx_RoomHeader_infoWrapper" type="button">Jane Doe</button>' +
    '<button aria-label="Threads" type="button"></button><button aria-label="Room info" type="button"></button>'
  return h
}

async function settle() {
  for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0))
}

async function boot(config: unknown = { ou_calls: { start: START } }) {
  vi.stubGlobal('fetch', vi.fn(async () => ({ json: async () => config })))
  new Function(SRC)()
  await settle()
}

beforeEach(() => {
  document.body.innerHTML = ''
  document.body.appendChild(header())
  members = [{ userId: '@me:matrix.acme.example', membership: 'join' }, { userId: '@jane:matrix.acme.example', membership: 'join' }]
  sent = []
  opened = []
  const room = { roomId: '!r:matrix.acme.example', getMembers: () => members }
  const cli = {
    getUserId: () => '@me:matrix.acme.example',
    getRoom: (id: string) => (id === room.roomId ? room : null),
    getUser: () => ({ displayName: 'Max <Mustermann>' }),
    sendEvent: vi.fn(async (...a: unknown[]) => { sent.push(a); return { event_id: '$e' } }),
  }
  ;(window as any).mxMatrixClientPeg = { get: () => cli }
  ;(window as any).mxSdkContext = { roomViewStore: { getRoomId: () => room.roomId } }
  vi.stubGlobal('open', vi.fn((url: string) => { opened.push(url); return { opener: window } }))
})

afterEach(() => { (window as any).ouCalls?.stop(); vi.unstubAllGlobals() })

describe('chat calls through Meetings', () => {
  it('puts Video and Voice call right after the room name, before Element\'s own buttons', async () => {
    await boot()
    const h = document.querySelector('header.mx_RoomHeader')!
    const kids = [...h.children].map((c) => c.className || c.getAttribute('aria-label'))
    expect(kids).toEqual(['avatar', 'mx_RoomHeader_infoWrapper', 'ou-call', 'Threads', 'Room info'])
    expect([...h.querySelectorAll('[data-ou-call]')].map((b) => b.getAttribute('aria-label'))).toEqual(['Video call', 'Voice call'])
  })

  it('a video call opens a new portal meeting and posts its link into the conversation', async () => {
    await boot()
    ;(document.querySelector('[data-ou-call="video"]') as HTMLButtonElement).click()
    await settle()
    expect(opened).toHaveLength(1)
    const url = opened[0]
    expect(url.startsWith(START)).toBe(true)
    expect(url.slice(START.length)).toMatch(ROOM_NAME)
    expect(sent).toHaveLength(1)
    const [roomId, type, content] = sent[0] as [string, string, Record<string, string>]
    expect(roomId).toBe('!r:matrix.acme.example')
    expect(type).toBe('m.room.message')
    expect(content.msgtype).toBe('m.text')
    expect(content.body).toBe(`Max <Mustermann> started a video call. Join: ${url}`)
    // the display name is escaped in the HTML version; the link is the meeting
    expect(content.formatted_body).toBe(`Max &lt;Mustermann&gt; started a video call. <a href="${url}">Join the call</a>`)
    expect(document.getElementById('ou-call-note')).toBeNull()
  })

  it('a voice call joins with the camera off and every call gets its own meeting', async () => {
    await boot()
    ;(document.querySelector('[data-ou-call="voice"]') as HTMLButtonElement).click()
    ;(document.querySelector('[data-ou-call="voice"]') as HTMLButtonElement).click()
    await settle()
    expect(opened.every((u) => u.endsWith('?audio=1'))).toBe(true)
    expect(opened[0]).not.toBe(opened[1])
    expect((sent[0][2] as Record<string, string>).body).toContain('started a voice call')
  })

  it('an invited person counts; a conversation with nobody else explains how to call someone', async () => {
    members = [{ userId: '@me:matrix.acme.example', membership: 'join' }, { userId: '@jane:matrix.acme.example', membership: 'invite' }]
    await boot()
    ;(document.querySelector('[data-ou-call="video"]') as HTMLButtonElement).click()
    expect(opened).toHaveLength(1)
    members = [{ userId: '@me:matrix.acme.example', membership: 'join' }, { userId: '@old:matrix.acme.example', membership: 'leave' }]
    ;(document.querySelector('[data-ou-call="video"]') as HTMLButtonElement).click()
    await settle()
    expect(opened).toHaveLength(1)
    expect(sent).toHaveLength(1)
    expect(document.getElementById('ou-call-note')!.textContent).toContain('start a chat with them')
  })

  it('without a window object (popup blocker, or the desktop app opening it itself) the link is posted and pointed to', async () => {
    vi.stubGlobal('open', vi.fn(() => null))
    await boot()
    ;(document.querySelector('[data-ou-call="video"]') as HTMLButtonElement).click()
    await settle()
    expect(sent).toHaveLength(1)
    expect(document.getElementById('ou-call-note')!.textContent).toContain('If the meeting did not open, use the Join the call link')
  })

  it('runs once per page', async () => {
    await boot()
    new Function(SRC)()
    await settle()
    expect(document.querySelectorAll('[data-ou-call]')).toHaveLength(2)
  })

  it('comes back when Element renders the header again', async () => {
    await boot()
    document.body.replaceChildren(header())
    await settle()
    expect(document.querySelectorAll('[data-ou-call]')).toHaveLength(2)
  })

  it('does nothing without a portal meeting address (no Meetings, or not the portal\'s /meet/)', async () => {
    for (const cfg of [{}, { ou_calls: {} }, { ou_calls: { start: 'http://app.acme.example/meet/' } },
      { ou_calls: { start: 'https://evil.example/x' } }, { ou_calls: { start: 'https://a.example/meet/"><img>' } }]) {
      document.body.replaceChildren(header())
      await boot(cfg)
      expect(document.querySelectorAll('[data-ou-call]')).toHaveLength(0)
      ;(window as any).ouCalls?.stop()
    }
  })
})
