// Offline tests. No live SIS account, browser, school downloads or Alice install.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createPlugin } from './index.mjs'
import { example, prefix } from './board.mjs'
import { createDraft, parseSelection } from './draft.mjs'
import { createRegistry, handbook, published, query } from './registry.mjs'
import { selectCourses, planSelection } from './choices.mjs'
import { parsePlan, schedule, compareCart, preferences } from './planner.mjs'
import { slots, clash } from './schedule.mjs'

const term = '2620'
const records = () => example(term)
const sample = { code: 'AAA1001', section: 'L01', nbr: '9001' }
const course = (code, nbr, time, period = '') => ({
  code,
  term,
  rows: [{ code, nbr, section: 'L01', status: 'Open', meetings: [{ time, period }] }],
})
const testInput = { term, year: 2026, major: '测试专业' }
const selectedStudy = {
  ...testInput,
  sources: [],
  warnings: [],
  sports: Array.from({ length: 6 }, (_, i) => ({
    key: String(i),
    name: '项目' + i,
    codes: i === 4 ? ['TST1205F', 'TST1205M'] : ['TST120' + (i + 1)],
  })),
  streams: [
    {
      name: '测试方向',
      page: 1,
      required: ['AAA1001'],
      alternatives: [['BBB1002', 'BBB1003']],
      pools: [
        { take: 1, max: 2, options: ['CCC3001', 'CCC3002', 'CCC3003'], exclusive: [['CCC3001', 'CCC3002']] },
      ],
    },
  ],
}

function host(withUi = false) {
  const effects = [],
    routes = new Map(),
    cards = new Map()
  const ctx = {
    effect(fn) {
      effects.push(fn())
    },
    provide(key, api) {
      ctx[key] = api
      return () => {
        delete ctx[key]
      }
    },
  }
  if (withUi) {
    ctx.http = {
      route(method, path, handler, meta) {
        assert.equal(meta.auth, 'admin')
        assert.equal(meta.owner, 'kexu-sis')
        assert(path.startsWith(prefix + '/'))
        const key = method + ' ' + path
        assert(!routes.has(key))
        routes.set(key, handler)
        return () => routes.delete(key)
      },
    }
    ctx.ui = {
      registerCard(c) {
        assert.ok(c.actions.length <= 4 && c.fields.length <= 16)
        cards.set(c.id, c)
        return () => {
          if (cards.get(c.id) === c) cards.delete(c.id)
        }
      },
    }
  }
  const plugin = createPlugin()
  plugin.apply(ctx)
  const run = async (name, body = {}, method = 'POST') => {
    const handler = routes.get(method + ' ' + prefix + '/' + name)
    assert(handler)
    return JSON.parse(await handler({ body }))
  }
  return {
    api: ctx.kexuSis,
    plugin,
    ctx,
    cards,
    routes,
    run,
    stop() {
      while (effects.length) effects.pop()?.()
    },
  }
}

test('import text, structured rows and linked tutorials without guessing the target term', () => {
  const plan = parsePlan('学期 2620\nAAA1001 L01 T01\nAAA1001 L01 T01')
  assert.equal(plan.term, term)
  assert.equal(plan.items.length, 1)
  assert.equal(plan.duplicates, 1)
  assert.equal(plan.items[0].tut, 'T01')
  assert.equal(parsePlan({ items: [sample, { code: sample.code, section: 'T02' }] }).items[0].tut, 'T02')
  assert.equal(parsePlan({ text: '课程代码,讲课班,班号\nAAA1001,L01,9001' }).items[0].nbr, '9001')
  assert.throws(() => parsePlan({ term: '2610', text: '学期 2620\nAAA1001 L01' }))
  assert.throws(() => parsePlan({ items: [sample], text: 'AAA1001 L01' }))
  assert.throws(() => parsePlan({ items: [sample, { ...sample, code: 'BBB1002' }] }))
})

test('cart comparison flags another section, missing components, and ambiguous snapshots', () => {
  const plan = { term, items: [sample] }
  const compare = (cart) => compareCart({ term, plan, cart })
  assert.equal(compare([]).pending.length, 1)
  assert.equal(compare([sample]).existing.length, 1)
  assert.equal(compare([{ ...sample, section: 'L02' }]).review.length, 1)
  assert.equal(compare([sample, sample]).review.length, 1)
  assert.equal(
    compareCart({ term, plan: { term, items: [{ ...sample, tut: 'T01' }] }, cart: [sample] }).review.length,
    1,
  )
  assert.throws(() => compareCart({ term: '2610', plan, cart: [] }))
})

test('avoid early classes and Friday, respect pins, keep linked classes, omit private data', () => {
  const input = {
    term,
    records: records(),
    filters: { early: true, friday: true },
    locks: { AAA1001: { main: 'L02' } },
  }
  input.records[0].rows[1].meetings[0].teacher = 'PRIVATE_SENTINEL'
  const { plans } = schedule(input)
  assert.ok(plans.length > 0 && plans.length <= 6)
  for (const p of plans) {
    assert(p.times.every((t) => t.start >= 600 && t.day !== 4))
    assert.equal(p.items[0].section, 'L02')
    assert.equal(p.items[0].tut, 'T01')
    assert(!JSON.stringify(p).includes('PRIVATE_SENTINEL'))
    assert.deepEqual(parsePlan(p).items, p.items)
  }
  input.locks.AAA1001.main = 'L01'
  assert.equal(schedule(input).plans.length, 0)
  delete input.records[0].links
  assert.equal(schedule({ ...input, locks: {} }).plans.length, 0)
})

test('no invented classes for incomplete catalogues, overlaps, unknown times, or closed sections', () => {
  const a = course('AAA1001', '123', '周一 10:00-11:00')
  const b = course('BBB1002', '456', 'Mon 10:30 am - 11:50 am')
  assert.equal(schedule({ term, records: [a, b] }).plans.length, 0)
  assert.equal(
    schedule({ term, records: [a], filters: { blocks: [{ day: -1, start: 650, end: 690 }] } }).plans.length,
    0,
  )
  assert.throws(() => schedule({ term, records: [a, { ...b, partial: true }] }))
  assert.throws(() => schedule({ term, records: [a, { ...b, term: '2610' }] }))
  assert.throws(() => schedule({ term, records: [a, a] }))
  assert.throws(() => schedule({ term, records: [a], filters: { friday: 'false' } }))
  b.rows[0].status = 'Closed'
  assert.equal(schedule({ term, records: [b] }).plans.length, 0)
  a.rows[0].meetings[0].time = 'TBA'
  assert.equal(schedule({ term, records: [a] }).plans.length, 0)
})

test('date ranges distinguish consecutive modules and reject invalid dates', () => {
  const get = (period) => slots({ meetings: [{ time: 'MoWe 10:00-11:50', period }] })
  const p = get('2027-01-01 - 2027-02-01')
  assert.equal(p.length, 2)
  assert(!clash(p, get('2027-02-02 - 2027-03-01')))
  assert(clash(p, get('2027-02-01 - 2027-03-01')))
  assert.equal(get('2027-02-30 - 2027-03-01').length, 0)
})

test('choose alternatives, one PE section and explicit electives before scheduling', () => {
  const selection = { alternatives: ['BBB1002'], electives: [['CCC3001']], sport: 'TST1205F' }
  const result = selectCourses(selectedStudy, selection)
  assert.deepEqual(result.codes, ['AAA1001', 'BBB1002', 'CCC3001', 'TST1205F'])
  for (const part of [
    { sport: undefined },
    { electives: [['CCC3001', 'CCC3002']] },
    { alternatives: ['CCC3002'] },
    { extra: ['TST1205M'] },
  ]) {
    assert.throws(() => selectCourses(selectedStudy, { ...selection, ...part }))
  }
  const rows = result.codes.map((code, i) =>
    course(code, String(9000 + i), ['Mo', 'Tu', 'We', 'Th'][i] + ' 10:00-11:00'),
  )
  assert.equal(planSelection(selectedStudy, { selection, records: rows }).plans.length, 1)
  assert.throws(() => planSelection(selectedStudy, { selection, records: rows.slice(1) }))
})

test('native study card keeps selections across option pages, never preselects a PE variant', () => {
  const draft = createDraft(selectedStudy, preferences())
  draft.act('nextPage')
  draft.act('pick0')
  draft.act('nextItem')
  draft.act('pick0')
  draft.act('nextItem')
  draft.act('pick2')
  assert.throws(() => draft.exportDraft(), /体育/)
  draft.act('prevItem')
  draft.act('prevItem')
  draft.act('pick1')
  draft.act('early')
  draft.act('friday')
  const current = draft.exportDraft()
  assert.deepEqual(current.codes, ['AAA1001', 'BBB1002', 'CCC3003', 'TST1205M'])
  assert.deepEqual(current.filters.days, [4])
  const cards = draft.cards({ field: (label, value) => label + ' ' + value, action: () => null })
  const text = cards.at(-1).fields.join('\n')
  assert.deepEqual(parseSelection(text), { ...testInput, codes: current.codes, filters: current.filters })
  assert.deepEqual(parseSelection(text.replaceAll('\n', '')), parseSelection(text))
  assert.throws(() => parseSelection(text.replace('CCC3003', '')))
  assert.throws(() => parseSelection(text + text))
  assert.throws(() => parseSelection(text.slice(0, -3)))
  current.filters.days.length = 0
  assert.deepEqual(draft.exportDraft().filters.days, [4])
})

const book = '<div class="list-body-title">主修课程规定</div><h3>学院</h3><a href="/page/123">测试专业</a>'
const link = (href) =>
  '<div class="list-content"><a href="' + href + '">下载</a><b class="list-title">2026 级</b></div>'
const pdf = '/sites/default/files/2026-01/demo.pdf'
const encode = (text) => new TextEncoder().encode(text)

test('registry only accepts the same origin, allowed paths, a matching cohort and a known PDF', async () => {
  assert.equal(query(testInput).semester, 2)
  assert.throws(() => query({ ...testInput, term: '2650' }))
  assert.equal(handbook(book)[0].id, '123')
  assert.equal(published(link(pdf)).length, 1)
  for (const path of [
    'https://example.org' + pdf,
    '//example.org' + pdf,
    pdf + '?data=1',
    pdf.replace('demo', 'a%2Fb'),
    '/demo.pdf',
  ]) {
    assert.deepEqual(published(link(path)), [])
  }
  const hits = []
  const registry = createRegistry(
    {},
    {
      load: async (url) => {
        const path = new URL(url).pathname
        hits.push(path)
        return encode(path === '/page/22' ? book : path === '/page/123' ? link(pdf) : '%PDF-1.7\nsynthetic')
      },
    },
  )
  await assert.rejects(registry.study(testInput), /未收录或已更新/)
  assert.deepEqual(hits, ['/page/22', '/page/123', pdf])
  registry.dispose()
  await assert.rejects(registry.majors())
})

test('Cordis mounts with admin-only endpoints, no write route, clean reload and disposal', async () => {
  const h = host(true)
  assert.equal((await h.run('status', {}, 'GET')).ok, true)
  assert(![...h.routes.keys()].some((k) => /\/(cart|validate|enroll|register)$/.test(k)))
  assert.equal((await h.run('demo')).ok, true)
  assert.equal(h.cards.size, 2)
  assert.equal((await h.run('export', {}, 'GET')).ok, false)
  assert.equal((await h.run('draft', {}, 'GET')).ok, false)
  assert.equal((await h.run('schedule', { term, records: records(), present: true })).ok, true)
  await h.run('early')
  await h.run('friday')
  assert.equal((await h.run('export', {}, 'GET')).items.length, 3)
  assert.equal((await h.run('parse', '{')).ok, false)
  assert.equal((await h.run('parse', { text: 'x'.repeat(530000) })).ok, false)
  h.plugin.onConfigUpdate({ term, year: 2026, major: '测试专业' })
  assert.equal(h.cards.size, 1)
  h.stop()
  assert.equal(h.ctx.kexuSis, undefined)
  assert.equal(h.routes.size + h.cards.size, 0)
  assert.throws(() => h.api.schedule({ term, records: records() }), /停用/)
})

test('write modes require a target term and explicit consent, and registration is unavailable', async () => {
  const h = host()
  let called = 0
  const task = h.api.createCartTask(async () => {
    called++
  })
  for (const options of [
    { term, mode: 'cart' },
    { mode: 'validate', consent: true },
    { term, mode: 'register', consent: true },
  ])
    await assert.rejects(task.execute([sample], options))
  assert.equal(called, 0)
  h.stop()
})

const fast = { pause: 0, poll: 1, pace: 0, timeout: 40 }
test('signed-in search page returns to cart without asking for a second login or adding an existing class', async () => {
  const h = host()
  let search = true
  const actions = []
  const bridge = async (op, data) => {
    if (op === 'open') return true
    if (op === 'act') {
      actions.push(data.key)
      search = false
      return { ok: true }
    }
    if (op === 'scan')
      return search
        ? { type: 'search', stamp: 'search', term, controls: { returnCart: 'returnCart' } }
        : { type: 'cart', stamp: 'cart', term, controls: {}, cart: [sample] }
    throw Error('unexpected browser operation')
  }
  const result = await h.api
    .createCartTask(bridge, undefined, fast)
    .execute([sample], { mode: 'cart', term, consent: true })
  assert.equal(result.states[0].status, 'existing')
  assert.deepEqual(actions, ['returnCart'])
  h.stop()
})

test('uncertain cart response is not retried', async () => {
  const h = host()
  const log = []
  let state = {
    type: 'cart',
    term,
    stamp: 'cart',
    cart: [],
    entry: { key: 'nbr', value: sample.nbr },
    controls: { enter: 'enter' },
  }
  const bridge = async (op, args) => {
    if (op === 'open') return true
    if (op === 'scan') return state
    log.push(args.key)
    if (args.key === 'enter') {
      state = {
        type: 'options',
        stamp: 'review',
        term,
        codes: [sample.code],
        numbers: [sample.nbr],
        sections: [sample.section],
        identities: [sample],
        controls: { next: 'next' },
      }
      return { ok: true }
    }
    return { error: 'stale' }
  }
  const result = await h.api
    .createCartTask(bridge, undefined, fast)
    .execute([{ nbr: sample.nbr }], { mode: 'cart', consent: true, term })
  assert(!result.ok)
  assert.deepEqual(log, ['enter', 'next'])
  h.stop()
})

test('only one browser task per instance and disposal stops subsequent clicks', async () => {
  const h = host()
  let release
  const pending = new Promise((r) => {
    release = r
  })
  const ops = []
  const bridge = async (op) => {
    ops.push(op)
    return pending
  }
  const task = h.api.createCartTask(bridge, undefined, fast)
  const result = task.execute([sample], { term })
  await assert.rejects(h.api.createCartTask(bridge).execute([sample], { term }), /进行中/)
  h.stop()
  release(true)
  assert.equal((await result).kind, 'stopped')
  assert.deepEqual(ops, ['open'])
})

test('browser adapter never evaluates the school login page or an unrelated site', async () => {
  const h = host()
  let url = 'https://sis.cuhk.edu.cn/sso/login_en.html'
  const denied = () => assert.fail('unexpected navigation or script')
  const bridge = h.api.browserBridge({
    url: () => url,
    isClosed: () => false,
    goto: denied,
    evaluate: denied,
    bringToFront: denied,
  })
  assert.equal((await bridge('scan')).type, 'login')
  url = 'https://example.org/'
  assert.equal((await bridge('scan')).type, 'blocked')
  await assert.rejects(bridge('open'))
  h.stop()
})
