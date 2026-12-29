import { r as asModule } from './rolldown-runtime.js?v=1796111369050'
import { An as createVNode } from './vendor-utils.js?v=1796111369050'

function paint(el) {
  if (!el || el.dataset.oceanAgentReady === '1') return
  const api = window.OceanAgentSettings
  if (!api || typeof api.render !== 'function') return
  el.dataset.oceanAgentReady = '1'
  api.render(el)
}

const AgentTab = {
  name: 'OceanAgentTab',
  setup() {
    return () => createVNode('div', {
      class: 'ocean-agent-tab-host',
      ref: (el) => {
        if (!el) return
        if (window.OceanAgentSettings) {
          paint(el)
          return
        }
        const timer = window.setInterval(() => {
          if (!window.OceanAgentSettings) return
          window.clearInterval(timer)
          paint(el)
        }, 50)
        window.setTimeout(() => window.clearInterval(timer), 5000)
      }
    })
  }
}

const t = asModule({ default: () => AgentTab })
export { t }
