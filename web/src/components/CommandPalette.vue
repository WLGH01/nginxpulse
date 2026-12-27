<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { Search, ArrowRight, Globe, ShieldAlert, X } from 'lucide-vue-next'

export interface PaletteNavItem {
  key: string
  label: string
  group: string
  icon?: any
}

const props = defineProps<{
  open: boolean
  navItems: PaletteNavItem[]
  domains: { host: string; alias?: string }[]
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'navigate', tab: string): void
  (e: 'select-host', host: string): void
  (e: 'select-ip', ip: string): void
}>()

const query = ref('')
const inputRef = ref<HTMLInputElement | null>(null)
const activeIdx = ref(0)
const resultsEl = ref<HTMLDivElement | null>(null)
let lastFocused: HTMLElement | null = null

const ipRegex = /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]{3,}$/

interface ResultEntry {
  id: string
  kind: 'nav' | 'domain' | 'ip'
  title: string
  subtitle: string
  value: string
  icon?: any
}

const results = computed<ResultEntry[]>(() => {
  const q = query.value.trim()
  const low = q.toLowerCase()
  const out: ResultEntry[] = []

  if (q && ipRegex.test(q) && q.includes('.') || (q.includes(':') && ipRegex.test(q))) {
    out.push({
      id: `ip:${q}`,
      kind: 'ip',
      title: `查看 IP 详情：${q}`,
      subtitle: '打开侧边栏分析归属地、状态码分布与封禁操作',
      value: q,
    })
  }

  for (const item of props.navItems) {
    if (!low || item.label.toLowerCase().includes(low) || item.group.toLowerCase().includes(low) || item.key.toLowerCase().includes(low)) {
      out.push({
        id: `nav:${item.key}`,
        kind: 'nav',
        title: item.label,
        subtitle: item.group || '主导航',
        value: item.key,
        icon: item.icon,
      })
    }
  }

  for (const d of props.domains) {
    const alias = d.alias || ''
    if (!low || d.host.toLowerCase().includes(low) || alias.toLowerCase().includes(low)) {
      out.push({
        id: `dom:${d.host}`,
        kind: 'domain',
        title: d.host,
        subtitle: alias ? `筛选域名 · ${alias}` : '筛选该域名流量数据',
        value: d.host,
      })
    }
  }

  return out.slice(0, 14)
})

watch(
  () => props.open,
  async (v) => {
    if (v) {
      lastFocused = document.activeElement as HTMLElement | null
      query.value = ''
      activeIdx.value = 0
      await nextTick()
      inputRef.value?.focus()
    } else {
      lastFocused?.focus({ preventScroll: true })
    }
  }
)

watch(query, () => {
  activeIdx.value = 0
  resultsEl.value?.scrollTo(0, 0)
})

function execute(entry: ResultEntry) {
  if (entry.kind === 'nav') {
    emit('navigate', entry.value)
  } else if (entry.kind === 'domain') {
    emit('select-host', entry.value)
  } else if (entry.kind === 'ip') {
    emit('select-ip', entry.value)
  }
  emit('close')
}

function onKeydown(e: KeyboardEvent) {
  if (!props.open || e.isComposing) return
  if (e.key === 'Escape') {
    e.preventDefault()
    emit('close')
  } else if (e.key === 'ArrowDown') {
    e.preventDefault()
    if (results.value.length) activeIdx.value = (activeIdx.value + 1) % results.value.length
  } else if (e.key === 'ArrowUp') {
    e.preventDefault()
    if (results.value.length) activeIdx.value = (activeIdx.value - 1 + results.value.length) % results.value.length
  } else if (e.key === 'Enter' && e.target === inputRef.value) {
    const entry = results.value[activeIdx.value]
    if (entry) {
      e.preventDefault()
      execute(entry)
    }
  }
  if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
    resultsEl.value?.children[activeIdx.value]?.scrollIntoView({ block: 'nearest' })
  }
}

onMounted(() => window.addEventListener('keydown', onKeydown))
onBeforeUnmount(() => window.removeEventListener('keydown', onKeydown))
</script>

<template>
  <Teleport to="body">
    <div v-if="open" role="dialog" aria-label="快速跳转" class="fixed inset-0 z-50 flex items-start justify-center pt-[8dvh] px-3 sm:pt-[12dvh]">
      <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="emit('close')"></div>
      <div class="relative z-10 w-full max-w-lg rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-2xl overflow-hidden">
        <div class="flex items-center gap-2.5 px-4 py-3 border-b border-[var(--border-subtle)]">
          <Search class="w-4 h-4 text-[var(--text-muted)] shrink-0" />
          <input
            ref="inputRef"
            v-model="query"
            placeholder="搜索页面、域名或 IP"
            aria-label="搜索页面、域名或 IP" class="min-w-0 flex-1 bg-transparent text-sm focus:outline-none placeholder:text-[var(--text-muted)]"
          />
          <button
            aria-label="关闭快速跳转" @click="emit('close')"
            class="p-1 rounded-md text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
          >
            <X class="w-4 h-4" />
          </button>
        </div>

        <div ref="resultsEl" class="max-h-[min(20rem,60dvh)] overflow-y-auto overscroll-contain p-2 space-y-0.5">
          <button
            v-for="(item, idx) in results"
            :key="item.id"
            @mousemove="activeIdx = idx"
            @click="execute(item)"
            class="w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-xl text-left text-xs transition cursor-pointer"
            :class="idx === activeIdx ? 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-300' : 'text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]'"
          >
            <div class="flex items-center gap-2.5 min-w-0">
              <component
                :is="item.kind === 'domain' ? Globe : item.kind === 'ip' ? ShieldAlert : item.icon"
                class="w-4 h-4 shrink-0"
                :class="item.kind === 'ip' ? 'text-amber-400' : idx === activeIdx ? 'text-indigo-400' : 'text-[var(--text-muted)]'"
              />
              <div class="min-w-0">
                <div class="font-medium truncate" :class="{ 'mono-num': item.kind !== 'nav' }">{{ item.title }}</div>
                <div class="text-[11px] text-[var(--text-muted)] truncate">{{ item.subtitle }}</div>
              </div>
            </div>
            <ArrowRight class="w-3.5 h-3.5 shrink-0 opacity-60" />
          </button>
          <div v-if="!results.length" class="py-8 text-center text-xs text-[var(--text-muted)]">
            未匹配到相关页面或域名
          </div>
        </div>

        <div class="px-4 py-2 border-t border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 flex items-center justify-between text-[11px] text-[var(--text-muted)]">
          <span>↑↓ 选择 · Enter 确认 · Esc 关闭</span>
          <span class="mono-num hidden sm:inline">Ctrl + K</span>
        </div>
      </div>
    </div>
  </Teleport>
</template>
