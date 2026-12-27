import { findMajor } from './curriculum.mjs'
import { prepareSchedule, solvePrepared, preferences, ensure } from './planner.mjs'
import { days, hm } from './schedule.mjs'
import { createDraft } from './draft.mjs'
import { termName } from './plan.mjs'

export const id = 'kexu-sis'
export const prefix = '/__alice/ext/' + id
const field = (label, value, tone = 'muted') => ({ label, value: String(value), tone })
const action = (key, label) => ({ id: key, label, method: 'POST', endpoint: prefix + '/' + key })
const sports = ['羽毛球', '网球', '游泳']

// Fictional, deterministic classes. Not tied to a live student, teacher or term.
export function example(term, sport = 0) {
  const course = (code, base, times) => ({
    code,
    term,
    rows: times.map((time, i) => ({
      code,
      section: 'L0' + (i + 1),
      nbr: String(base + i),
      status: 'Open',
      meetings: [{ time }],
    })),
  })
  const math = course('AAA1001', 9001, ['MoWe 08:30-09:50', 'MoWe 10:30-11:50', 'TuTh 13:30-14:50'])
  math.rows.push({
    code: math.code,
    section: 'T01',
    nbr: '9004',
    status: 'Open',
    meetings: [{ time: 'We 15:30-16:20' }],
  })
  math.links = Object.fromEntries(['9001', '9002', '9003'].map((n) => [n, { tut: ['9004'], lab: [] }]))
  return [
    math,
    course('BBB1002', 9011, ['Fr 11:00-12:20', 'Tu 10:30-11:50', 'Th 13:00-14:20']),
    course(
      'TST120' + (sport + 1),
      9021 + sport * 2,
      [
        ['Tu 14:30-16:20', 'Th 15:30-17:20'],
        ['Mo 14:00-15:50', 'Th 10:30-12:20'],
        ['We 12:30-14:20', 'Fr 10:30-12:20'],
      ][sport],
    ),
  ]
}

function idle(config) {
  return {
    title: '课序 · 快速排课',
    badge: '待选课',
    badgeTone: 'muted',
    subtitle: '试排使用虚构班次。读取官网仅访问教务处公开的本科生手册。',
    fields: [
      field('专业', config.major, 'accent'),
      field('入学年份', config.year),
      field('目标学期', termName(config.term)),
      field('排课', '选择方向、替代课和体育项目'),
      field('购物车', '需连接本机 SIS 窗口'),
    ],
    actions: [
      action('demo', '试排示例'),
      action('handbook', '读取修读计划'),
      action('term', '下一学期'),
      action('majors', '专业与年级'),
    ],
  }
}

export function createBoard(ctx, haveHttp) {
  let config,
    unmount = () => {},
    pane = 'home',
    request,
    result,
    study,
    draft,
    majors = [],
    ix = 0,
    sport = 0,
    revision = 0
  function paint() {
    if (!ctx.ui?.registerCard) return
    let card = idle(config)
    const extra = []
    if (pane === 'majors') {
      const group = majors.filter((m) => m.school === majors[ix].school)
      card = {
        title: '课序 · ' + majors[ix].school,
        subtitle: termName(config.term) + ' · 可切换专业和入学年。选择会保留到本次插件停用或重载。',
        badge: config.year + ' 级',
        badgeTone: 'accent',
        fields: group.map((m, i) =>
          field(
            String(i + 1).padStart(2, '0'),
            (m === majors[ix] ? '✓ ' : '') + m.name,
            m === majors[ix] ? 'accent' : 'muted',
          ),
        ),
        actions: [
          action('school', '下一学院'),
          action('major', '下一专业'),
          action('year', '切换入学年'),
          action('home', '采用并返回'),
        ],
      }
    } else if (pane === 'study') {
      const [main, ...choices] = draft.cards({ field, action })
      card = {
        ...main,
        title: '课序 · ' + study.major,
        subtitle: study.year + ' 级 · ' + termName(study.term) + ' · 仅为修读建议',
      }
      extra.push(...choices)
    } else if (pane === 'demo' || pane === 'schedule') {
      const demo = pane === 'demo',
        p = result.plans[ix],
        filters = result.filters
      const fields = [
        field(
          '排课条件',
          [filters.early ? '10 点后' : '允许早课', filters.days.includes(4) ? '周五休息' : '允许周五'].join(
            ' · ',
          ),
        ),
      ]
      if (demo) fields.push(field('体育示例', sports[sport], 'accent'))
      if (p) {
        fields.push(field('上课时间', p.days + ' 天 · ' + p.first + '–' + p.last, 'ok'))
        for (const [i, d] of days.entries()) {
          const lessons = p.times.filter((t) => t.day === i)
          if (i >= 5 && !lessons.length) continue
          fields.push(
            field(
              d,
              lessons.map((t) => hm(t.start) + ' ' + t.code + ' ' + t.section).join(' · ') || '无课',
              lessons.length ? 'muted' : 'ok',
            ),
          )
        }
      } else fields.push(field('待调整', result.errors[0], 'warn'))
      if (result.incomplete) fields.push(field('关联班', '部分关联班未核实，仅展示已核实的组合。', 'warn'))
      if (result.truncated) fields.push(field('搜索范围', '仅展示本次找到的方案', 'warn'))
      card = {
        title: demo ? '课序 · 示例课表' : '课序 · 我的方案',
        subtitle: demo
          ? '以下班次均为虚构，不可用于 SIS。'
          : termName(result.term) + ' · ' + result.summary + ' · 未写入购物车',
        badge: p ? '方案 ' + (ix + 1) + ' / ' + result.plans.length : '无可用组合',
        badgeTone: p ? 'accent' : 'warn',
        fields,
        actions: [
          action('early', filters.early ? '允许早课' : '不要早八'),
          action('friday', filters.days.includes(4) ? '允许周五' : '周五没课'),
          ...(result.plans.length > 1 ? [action('next', '下一方案')] : []),
          action('home', '返回'),
        ],
      }
    }
    const cards = [card, ...extra]
    if (pane === 'demo')
      cards.push({
        title: '体育项目 · 示例',
        subtitle: '切换项目后保留排课偏好，重新检查所有班次。',
        badge: sports[sport],
        badgeTone: 'accent',
        fields: sports.map((name, i) =>
          field(
            name,
            ['周二下午 / 周四下午', '周一下午 / 周四上午', '周三中午 / 周五上午'][i],
            i === sport ? 'accent' : 'muted',
          ),
        ),
        actions: sports.map((name, i) => action('pick' + i, name)),
      })
    const disposers = []
    try {
      for (const [i, c] of cards.entries()) {
        disposers.push(
          ctx.ui.registerCard(
            { ...c, id: id + '.' + i, owner: id, order: 94 + i, actions: haveHttp ? c.actions : [] },
            id,
          ),
        )
      }
    } catch (e) {
      for (const dispose of disposers.reverse()) dispose()
      throw e
    }
    const previous = unmount
    unmount = () => {
      for (const dispose of disposers) dispose()
    }
    previous()
  }
  const home = () => {
    revision++
    pane = 'home'
    request = result = study = draft = undefined
    ix = sport = 0
    paint()
    return { summary: config.major + ' · ' + termName(config.term) }
  }
  function show(input, demo = false, incomplete = false) {
    const checked = prepareSchedule(input)
    const next = solvePrepared(checked)
    revision++
    request = checked
    study = draft = undefined
    result = structuredClone({ ...next, incomplete })
    pane = demo ? 'demo' : 'schedule'
    ix = 0
    paint()
    return next
  }
  return {
    configure(options) {
      config = { ...options }
      return home()
    },
    show,
    async act(name, api) {
      if (name === 'majors') {
        const current = ++revision
        const list = await api.majors()
        ensure(current === revision, '排课条件已变化，请重试。')
        majors = list
        ix = Math.max(0, majors.indexOf(findMajor(majors, config.major)))
        config.major = majors[ix].name
        request = result = study = draft = undefined
        pane = 'majors'
        paint()
        return { summary: config.major + ' · ' + config.year + ' 级' }
      }
      if (['school', 'major', 'year'].includes(name)) {
        ensure(pane === 'majors' && majors.length, '请打开专业与年级卡片。')
        const school = majors[ix].school
        if (name === 'school') {
          const schools = [...new Set(majors.map((m) => m.school))]
          const next = schools[(schools.indexOf(school) + 1) % schools.length]
          ix = majors.findIndex((m) => m.school === next)
        } else if (name === 'major') {
          const group = majors.filter((m) => m.school === school)
          ix = majors.indexOf(group[(group.indexOf(majors[ix]) + 1) % group.length])
        } else {
          const year = 2000 + Number(config.term.slice(0, 2))
          config.year = config.year > year - 5 ? config.year - 1 : year
        }
        revision++
        config.major = majors[ix].name
        paint()
        return { summary: config.major + ' · ' + config.year + ' 级' }
      }
      if (name === 'home') return home()
      if (name === 'term') {
        const n = Number(config.term.slice(0, 2)),
          second = config.term.endsWith('20')
        const next = 2000 + n + (second ? 1 : 0) - config.year
        config.term =
          next >= 6
            ? String(config.year).slice(-2) + '10'
            : String(100 + n + (second ? 1 : 0)).slice(-2) + (second ? '10' : '20')
        return home()
      }
      if (name === 'handbook') {
        const current = ++revision
        const loaded = await api.study({ ...config })
        ensure(current === revision, '排课条件已变化，请重试。')
        pane = 'study'
        request = result = undefined
        study = loaded
        draft = createDraft(study, config.filters)
        ix = sport = 0
        paint()
        return { summary: study.summary }
      }
      if (name === 'demo') {
        sport = 0
        const next = show({ term: config.term, records: example(config.term), filters: config.filters }, true)
        return { summary: next.summary }
      }
      if (pane === 'study') {
        revision++
        const summary = draft.act(name)
        paint()
        return { summary }
      }
      ensure(result, '请先生成课表。')
      const demo = pane === 'demo'
      if (name === 'next' && result.plans.length) {
        revision++
        ix = (ix + 1) % result.plans.length
        paint()
        return { summary: '方案 ' + (ix + 1) + ' / ' + result.plans.length }
      }
      const f = preferences(result.filters)
      let records = request.records
      if (name === 'early') f.early = !f.early
      else if (name === 'friday') f.days = f.days.includes(4) ? f.days.filter((d) => d !== 4) : [...f.days, 4]
      else if (/^pick[0-2]$/.test(name) && demo) {
        sport = Number(name.at(-1))
        records = example(request.term, sport)
      } else throw Error('请刷新当前卡片。')
      const next = show({ ...request, records, filters: f }, demo, result.incomplete)
      return { summary: next.summary }
    },
    exportDraft() {
      ensure(pane === 'study' && draft, '请先读取修读计划。')
      return draft.exportDraft()
    },
    exportPlan() {
      ensure(pane === 'schedule' && result?.plans[ix], '没有可导出的正式方案。')
      const { term, career, items } = result.plans[ix]
      return structuredClone({ term, career, items })
    },
    dispose() {
      revision++
      request = result = study = draft = undefined
      unmount()
    },
  }
}
