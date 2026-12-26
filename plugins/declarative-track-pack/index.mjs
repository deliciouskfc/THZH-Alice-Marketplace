import rules from './tracks.json' with { type: 'json' }

const name = 'declarative-track-pack'
const allIds = rules.map((r) => r.id)

export default {
  name,
  displayName: 'Literal Formatting Tracks',
  description: 'Opt-in pure JSON declarative FST literal unit and arrow formatting tracks.',
  version: '1.0.0',
  inject: ['pipeline', 'ui'],
  defaultConfig: { tracks: allIds },
  apply(ctx, config = {}) {
    const enabled = Array.isArray(config.tracks) ? config.tracks : allIds
    ctx.effect(() => ctx.ui.registerTab({
      id: name,
      owner: name,
      label: 'Formatting',
      shortLabel: 'Format',
      title: 'Literal Formatting Tracks',
      subtitle: 'Declarative JSON FST literal unit and arrow formatting',
      builtin: false,
      order: 98,
    }))
    ctx.effect(() => ctx.ui.registerCommand({
      id: `${name}.open`,
      owner: name,
      title: 'Open Formatting Tracks',
      subtitle: 'Literal Formatting Tracks',
      tab: name,
    }))
    ctx.effect(() => ctx.ui.registerCard({
      id: `${name}.rules`,
      owner: name,
      tab: name,
      title: 'Literal Formatting Rules',
      fields: rules.map((r) => ({
        label: r.prefix.trim(),
        value: enabled.includes(r.id) ? 'On' : 'Off',
        tone: enabled.includes(r.id) ? 'ok' : 'muted',
      })),
    }))
    for (const r of rules) {
      if (!enabled.includes(r.id)) continue
      ctx.effect(() => ctx.pipeline.registerTrack({
        id: `${name}:${r.id}`,
        owner: name,
        kind: r.id,
        priority: 100,
        spec: {
          version: 1,
          match: { kind: 'prefix', literals: [r.prefix] },
          decodePairs: r.decodePairs,
          fstOptions: { cleanCjkSpaces: false },
        },
      }))
    }
  },
}
