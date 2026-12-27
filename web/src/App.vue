<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, onBeforeUnmount, ref, watch } from 'vue'
import {
  Activity, KeyRound, ShieldCheck, LayoutDashboard, Globe, MapPinned, Search,
  MonitorSmartphone, Gauge, ArrowUpDown, Settings, Sun, Moon,
  LogOut, PanelLeftClose, PanelLeftOpen, Radio, Menu, X, ShieldBan, ShieldOff, ScrollText, RefreshCw
} from 'lucide-vue-next'
import { apiFetch, createRequestGuard, setUnauthorizedHandler } from './lib/api'
import LoginView from './views/LoginView.vue'
import CommandPalette from './components/CommandPalette.vue'

const DashboardView = defineAsyncComponent(() => import('./views/DashboardView.vue'))
const DomainsView = defineAsyncComponent(() => import('./views/DomainsView.vue'))
const GeoIPView = defineAsyncComponent(() => import('./views/GeoIPView.vue'))
const StatusView = defineAsyncComponent(() => import('./views/StatusView.vue'))
const ClientsView = defineAsyncComponent(() => import('./views/ClientsView.vue'))
const LatencyView = defineAsyncComponent(() => import('./views/LatencyView.vue'))
const TrafficView = defineAsyncComponent(() => import('./views/TrafficView.vue'))
const Fail2banView = defineAsyncComponent(() => import('./views/Fail2banView.vue'))
const BanCenterView = defineAsyncComponent(() => import('./views/BanCenterView.vue'))
const LogsView = defineAsyncComponent(() => import('./views/LogsView.vue'))
const SettingsView = defineAsyncComponent(() => import('./views/SettingsView.vue'))
const IPDrawer = defineAsyncComponent(() => import('./components/IPDrawer.vue'))

type TabKey = 'dashboard'|'domains'|'certs'|'geoip'|'status'|'clients'|'latency'|'traffic'|'fail2ban'|'bans'|'logs'|'settings'|'whitelist'
const groups: {name:string; items:{key:TabKey;label:string;icon:any}[]}[] = [
  { name: '', items: [{key:'dashboard', label:'总览仪表盘', icon:LayoutDashboard}] },
  { name: '站点管理', items: [
    {key:'domains', label:'反向代理', icon:Globe},
    {key:'certs', label:'SSL 证书', icon:KeyRound},
  ]},
  { name: '数据分析', items: [
    {key:'traffic', label:'流量与带宽', icon:ArrowUpDown},
    {key:'geoip', label:'IP 与地域', icon:MapPinned},
    {key:'clients', label:'客户端与来源', icon:MonitorSmartphone},
    {key:'status', label:'状态与耗时', icon:Gauge},
    {key:'logs', label:'实时日志', icon:ScrollText},
  ]},
  { name: '安全防护', items: [
    {key:'bans', label:'封禁中心', icon:ShieldOff},
    {key:'whitelist', label:'白名单', icon:ShieldCheck},
    {key:'fail2ban', label:'Fail2ban', icon:ShieldBan},
  ]},
  { name: '系统', items: [{key:'settings', label:'系统设置', icon:Settings}] },
]
const selectedNav = computed(() => activeTab.value === 'latency' ? 'status' : activeTab.value)
const title = computed(() => groups.flatMap(g => g.items).find(i => i.key===selectedNav.value)?.label)
const analytics = computed(() => ['dashboard','traffic','geoip','clients','status','latency','logs'].includes(activeTab.value))

const ranges = [
  { key: '1h', label: '1h' },
  { key: '6h', label: '6h' },
  { key: '24h', label: '24h' },
  { key: '7d', label: '7d' },
  { key: '30d', label: '30d' },
  { key: '90d', label: '90d' },
]

const paletteNavItems = computed(() =>
  groups.flatMap((g) => g.items.map((i) => ({ key: i.key, label: i.label, group: g.name || '核心', icon: i.icon })))
)

const authChecked = ref(false)
const authFailed = ref(false)
const initialized = ref(true)
const shortcut = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘ K' : 'Ctrl K'
const user = ref<any>(null)
const mockMode = ref(false)

const validTabs = new Set<TabKey>([
  'dashboard', 'domains', 'certs', 'geoip', 'status', 'clients',
  'latency', 'traffic', 'fail2ban', 'bans', 'logs', 'settings', 'whitelist',
])

function readTabFromHash(): TabKey {
  const h = window.location.hash.replace(/^#/, '') as TabKey
  return validTabs.has(h) ? h : 'dashboard'
}

const activeTab = ref<TabKey>(readTabFromHash())
const range = ref(localStorage.getItem('np_range') || '24h')
if (!ranges.some((r) => r.key === range.value)) range.value = '24h'
const host = ref('all')
type DomainOption = { host: string; alias: string }
const domainOptions = ref<DomainOption[]>([])
const domainRequests = createRequestGuard()
const liveRefresh = ref(true)
const refreshTick = ref(0)
const collapsed = ref(localStorage.getItem('np_collapsed') === '1')
watch(collapsed, v => localStorage.setItem('np_collapsed', v ? '1' : '0'))
watch(range, v => localStorage.setItem('np_range', v))
watch(activeTab, (tab) => {
  if (window.location.hash !== `#${tab}`) {
    window.history.replaceState(null, '', `#${tab}`)
  }
  window.scrollTo(0, 0)
  mobileMenu.value = false
})
function handleHashChange() {
  const next = readTabFromHash()
  if (next !== activeTab.value) activeTab.value = next
}
const mobileMenu = ref(false)
const selectedIP = ref<string | null>(null)
const paletteOpen = ref(false)
const logsInitialQuery = ref('')
const logsInitialStatus = ref('')

function inspectStatusLogs(status: string) {
  logsInitialStatus.value = status
  activeTab.value = 'logs'
}
const manualSpin = ref(false)

function triggerManualRefresh() {
  refreshTick.value++
  manualSpin.value = true
  setTimeout(() => { manualSpin.value = false }, 450)
}

function inspectIPLogs(ip: string) {
  logsInitialQuery.value = ip
  selectedIP.value = null
  activeTab.value = 'logs'
}

function handleGlobalKeydown(e: KeyboardEvent) {
  if (!user.value) return
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    paletteOpen.value = !paletteOpen.value
    return
  }
  if (e.key === 'Escape') {
    if (paletteOpen.value) {
      paletteOpen.value = false
    } else if (mobileMenu.value) {
      mobileMenu.value = false
    }
    return
  }
  const tag = (e.target as HTMLElement | null)?.tagName
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (e.target as HTMLElement | null)?.isContentEditable) {
    return
  }
  if (!e.ctrlKey && !e.metaKey && !e.altKey && e.key.toLowerCase() === 'r') {
    e.preventDefault()
    triggerManualRefresh()
  }
}

const isDark = ref(localStorage.getItem('np_theme') !== 'light')
watch(
  isDark,
  (v) => {
    document.documentElement.classList.toggle('dark', v)
    localStorage.setItem('np_theme', v ? 'dark' : 'light')
  },
  { immediate: true }
)

let timer: any = null

function startTimer() {
  stopTimer()
  if (liveRefresh.value && user.value && !document.hidden) {
    timer = setInterval(() => {
      if (!document.hidden) {
        refreshTick.value++
      }
    }, 5000)
  }
}

function stopTimer() {
  if (timer) {
    clearInterval(timer)
    timer = null
  }
}

function handleVisibilityChange() {
  if (document.hidden) {
    stopTimer()
  } else if (liveRefresh.value && user.value) {
    refreshTick.value++
    startTimer()
  }
}

watch([liveRefresh, user], startTimer)

async function loadDomainsList() {
  const { signal, isCurrent } = domainRequests.next()
  try {
    const res = await apiFetch<{ domains: DomainOption[] }>('/api/domains?options=1', { signal })
    if (isCurrent()) domainOptions.value = res.domains
  } catch {
    // Keep the last successful list during a transient failure.
  }
}

watch(user, (current) => {
  if (current) {
    void loadDomainsList()
  } else {
    domainRequests.cancel()
    domainOptions.value = []
    selectedIP.value = null
    paletteOpen.value = false
    host.value = 'all'
    logsInitialQuery.value = ''
    logsInitialStatus.value = ''
    mobileMenu.value = false
  }
})

async function checkAuth() {
  authChecked.value = false
  authFailed.value = false
  try {
    const res = await apiFetch('/api/auth/status')
    if (typeof res.initialized !== 'boolean') throw new Error('登录状态无效')
    initialized.value = res.initialized
    mockMode.value = !!res.mock_mode
    if (res.authenticated && res.user) {
      user.value = res.user
    }
  } catch {
    authFailed.value = true
  } finally {
    authChecked.value = true
  }
}

function onAuthenticated(u: any) {
  initialized.value = true
  user.value = u
}

async function logout() {
  await apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {})
  user.value = null
  stopTimer()
}

function selectHostFilter(h: string) {
  host.value = host.value === h ? 'all' : h
}

function onPaletteSelectHost(h: string) {
  host.value = h
  if (!analytics.value) {
    activeTab.value = 'dashboard'
  }
}

onMounted(() => {
  setUnauthorizedHandler(() => {
    user.value = null
    stopTimer()
  })
  document.addEventListener('visibilitychange', handleVisibilityChange)
  window.addEventListener('hashchange', handleHashChange)
  window.addEventListener('keydown', handleGlobalKeydown)
  checkAuth()
})
onBeforeUnmount(() => {
  domainRequests.cancel()
  setUnauthorizedHandler(null)
  document.removeEventListener('visibilitychange', handleVisibilityChange)
  window.removeEventListener('hashchange', handleHashChange)
  window.removeEventListener('keydown', handleGlobalKeydown)
  stopTimer()
})
</script>

<template>
  <div v-if="!authChecked" class="min-h-screen flex items-center justify-center bg-[var(--bg-canvas)]">
    <div class="w-8 h-8 rounded-full border-2 border-indigo-500 border-t-transparent animate-spin"></div>
  </div>

  <div v-else-if="authFailed" role="alert" class="min-h-screen flex flex-col gap-4 items-center justify-center text-sm">
    <Activity class="size-8 text-indigo-500" />
    暂时无法获取登录状态
    <button @click="checkAuth" class="rounded-lg px-4 py-2 bg-indigo-600 text-white">重新连接</button>
  </div>

  <LoginView v-else-if="!user" :initialized="initialized" @authenticated="onAuthenticated" />

  <div v-else class="min-h-screen flex bg-[var(--bg-canvas)] text-[var(--text-primary)]">
    <!-- Desktop Sidebar -->
    <aside
      class="hidden lg:flex flex-col shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 backdrop-blur-md transition-all duration-200 sticky top-0 h-screen"
      :class="collapsed ? 'w-[68px]' : 'w-52'"
    >
      <div class="h-14 px-4 flex items-center gap-2.5 border-b border-[var(--border-subtle)]">
        <div class="w-8 h-8 rounded-xl bg-gradient-to-br from-indigo-500 to-violet-600 flex items-center justify-center shrink-0 shadow-md shadow-indigo-500/20">
          <Activity class="w-4 h-4 text-white" />
        </div>
        <div v-if="!collapsed" class="min-w-0">
          <div class="text-sm font-semibold tracking-tight truncate">NginxPulse</div>
          <div v-if="mockMode" class="text-[10px] text-amber-400 leading-none mt-0.5">MOCK 演示模式</div>
        </div>
      </div>

      <nav class="flex-1 p-2.5 overflow-y-auto">
        <div v-for="group in groups" :key="group.name" class="mb-3">
          <div v-if="group.name && !collapsed" class="text-[11px] font-medium text-[var(--text-muted)] px-3 mb-1 tracking-widest">{{ group.name }}</div>
          <button v-for="item in group.items" :key="item.key" :title="item.label" :aria-current="selectedNav === item.key ? 'page' : undefined"
            @click="activeTab=item.key; mobileMenu=false"
            class="w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium transition cursor-pointer"
            :class="selectedNav===item.key ? 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-400' : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'">
            <component :is="item.icon" class="w-4 h-4 shrink-0"/>
            <span v-if="!collapsed">{{ item.label }}</span>
          </button>
        </div>
      </nav>

      <div class="p-2.5 border-t border-[var(--border-subtle)]">
        <button
          :aria-label="collapsed ? '展开导航' : '收起导航'"
          @click="collapsed = !collapsed"
          class="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-xl text-xs text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] transition cursor-pointer"
        >
          <PanelLeftOpen v-if="collapsed" class="w-4 h-4" />
          <PanelLeftClose v-else class="w-4 h-4" />
          <span v-if="!collapsed">收起导航</span>
        </button>
      </div>
    </aside>

    <!-- Mobile Drawer Nav -->
    <Teleport to="body">
      <div v-if="mobileMenu" class="mobile-drawer fixed inset-0 z-50 lg:hidden flex">
        <div class="fixed inset-0 bg-black/60" @click="mobileMenu = false"></div>
        <aside class="relative z-10 w-64 bg-[var(--bg-surface)] h-full p-4 flex flex-col">
          <div class="flex items-center justify-between pb-4 border-b border-[var(--border-subtle)]">
            <span class="font-semibold text-sm">NginxPulse</span>
            <button aria-label="关闭导航" class="p-2" @click="mobileMenu = false"><X class="w-5 h-5" /></button>
          </div>
          <nav class="flex-1 py-2.5 overflow-y-auto">
            <div v-for="group in groups" :key="group.name" class="mb-3">
              <div v-if="group.name" class="text-[11px] font-medium text-[var(--text-muted)] px-3 mb-1 tracking-widest">{{ group.name }}</div>
              <button v-for="item in group.items" :key="item.key" :title="item.label" :aria-current="selectedNav === item.key ? 'page' : undefined"
                @click="activeTab=item.key; mobileMenu=false"
                class="w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium transition cursor-pointer"
                :class="selectedNav===item.key ? 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-400' : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'">
                <component :is="item.icon" class="w-4 h-4 shrink-0"/>
                <span>{{ item.label }}</span>
              </button>
            </div>
          </nav>
          <button @click="logout" class="sm:hidden flex items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-4 pb-2 text-sm">
            <span class="truncate">{{ user.username }}</span>
            <span class="flex shrink-0 gap-2 items-center text-[var(--text-secondary)]"><LogOut class="size-4"/>退出登录</span>
          </button>
        </aside>
      </div>
    </Teleport>

    <!-- Main Column -->
    <div class="flex-1 min-w-0 flex flex-col">
      <!-- Top Global Filter Bar -->
      <header class="sticky top-0 z-30 min-h-14 py-2 px-3 lg:px-5 flex-wrap border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 backdrop-blur-xl flex items-center justify-between gap-x-2 gap-y-2">
        <div class="flex items-center gap-1.5 min-w-0">
          <button @click="mobileMenu = true" aria-label="打开导航" class="lg:hidden p-2 -ml-1.5 rounded-lg hover:bg-[var(--bg-elevated)]">
            <Menu class="w-5 h-5" />
          </button>

          <h1 class="text-[15px] font-semibold truncate">{{ title }}</h1>
        </div>
        <div v-if="analytics || activeTab === 'domains'" class="order-3 xl:order-none flex w-full xl:w-auto min-w-0 items-center gap-2 xl:mr-auto xl:ml-3 xl:flex-1">
          <!-- Time Range Switcher -->
          <select v-model="range" aria-label="时间范围" class="sm:hidden h-9 px-2 text-xs rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" :class="analytics ? 'w-28' : 'w-full'">
            <option v-for="r in ranges" :key="r.key" :value="r.key">近 {{ r.key.slice(0,-1) }} {{ r.key.endsWith('h') ? '小时' : '天' }}</option>
          </select>
          <div class="hidden sm:inline-flex items-center rounded-xl p-0.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs">
            <button
              v-for="r in ranges"
              :key="r.key"
              @click="range = r.key"
              :aria-pressed="range === r.key"
              class="mono-num px-2 sm:px-2.5 py-1 rounded-lg transition cursor-pointer"
              :class="range === r.key ? 'bg-indigo-600 text-white font-medium shadow-xs' : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'"
            >
              {{ r.label }}
            </button>
          </div>

          <!-- Domain Filter (works on mobile & desktop) + one-click clear -->
          <div v-if="analytics" class="inline-flex flex-1 min-w-0 items-center gap-1">
            <select aria-label="域名筛选"
              v-model="host"
              class="min-w-0 w-full h-9 sm:h-8 sm:max-w-[230px] px-2.5 sm:px-3 py-1.5 rounded-xl text-xs border focus:border-indigo-500 focus:outline-none truncate transition"
              :class="host !== 'all' ? 'bg-indigo-500/12 border-indigo-500/40 text-indigo-600 dark:text-indigo-300 font-medium' : 'bg-[var(--bg-elevated)] border-[var(--border-subtle)]'"
            >
              <option value="all">全部域名 ({{ domainOptions.length }})</option>
              <option v-if="host !== 'all' && !domainOptions.some(d => d.host === host)" :value="host">{{ host }}</option>
              <option v-for="d in domainOptions" :key="d.host" :value="d.host">
                {{ d.alias ? `${d.alias} (${d.host})` : d.host }}
              </option>
            </select>
            <button
              v-if="host !== 'all'"
              @click="host = 'all'"
              class="p-2.5 sm:p-2 rounded-lg bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 hover:bg-indigo-500/25 text-xs cursor-pointer"
              title="清除域名筛选"
            >
              <X class="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div class="flex items-center gap-1 sm:gap-2 [&>button]:h-9 sm:[&>button]:h-8 [&>button]:min-w-9 sm:[&>button]:min-w-8 [&>button]:justify-center [&>button]:rounded-lg">
          <!-- Quick Command Palette -->
          <button
            @click="paletteOpen = true"
            class="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-[var(--border-hover)] text-[var(--text-secondary)] transition cursor-pointer"
            :title="'快速跳转页面 / 域名 / IP (' + shortcut + ')'" aria-label="快速跳转"
          >
            <Search class="w-3.5 h-3.5" />
            <span class="hidden lg:inline text-[var(--text-muted)]">快速跳转</span>
            <kbd class="hidden lg:inline px-1.5 py-0.2 rounded bg-[var(--bg-surface)] border border-[var(--border-subtle)] mono-num text-[10px] text-[var(--text-muted)]">{{ shortcut }}</kbd>
          </button>

          <template v-if="!['settings','whitelist'].includes(activeTab)">
          <button
            @click="triggerManualRefresh"
            class="p-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-[var(--border-hover)] text-[var(--text-secondary)] transition cursor-pointer"
            title="立即刷新数据 (快捷键 R)"
          >
            <RefreshCw class="w-3.5 h-3.5" :class="{ 'animate-spin': manualSpin }" />
          </button>
          <!-- Live Refresh Toggle -->
          <button
            @click="liveRefresh = !liveRefresh"
            class="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs border transition cursor-pointer"
            :class="
              liveRefresh
                ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/25'
                : 'bg-[var(--bg-elevated)] text-[var(--text-muted)] border-[var(--border-subtle)]'
            "
            :aria-pressed="liveRefresh"
            :title="liveRefresh ? '暂停自动刷新（每 5 秒）' : '恢复自动刷新（每 5 秒）'"
          >
            <Radio class="w-3.5 h-3.5" :class="{ 'animate-pulse': liveRefresh }" />
            <span class="hidden sm:inline">{{ liveRefresh ? '实时 5s' : '已暂停' }}</span>
          </button>

          </template>
          <!-- Theme Toggle -->
          <button
            @click="isDark = !isDark"
            class="p-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-[var(--border-hover)] text-[var(--text-secondary)] transition cursor-pointer"
            title="切换深色/浅色主题"
          >
            <Sun v-if="isDark" class="w-4 h-4" />
            <Moon v-else class="w-4 h-4" />
          </button>

          <!-- Logout -->
          <button
            @click="logout"
            class="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-rose-500/40 hover:text-rose-400 transition cursor-pointer"
            title="退出登录"
          >
            <LogOut class="w-3.5 h-3.5" />
            <span class="truncate max-w-24">{{ user.username }}</span>
          </button>
        </div>
      </header>

      <!-- Active View -->
      <main class="flex-1 p-3 lg:p-5 max-w-[1600px] w-full mx-auto">
        <div v-if="selectedNav === 'status'" class="mb-4 inline-flex text-xs rounded-xl p-1 bg-[var(--bg-elevated)]">
          <button @click="activeTab='status'" class="px-4 py-2 rounded-lg" :class="activeTab==='status' && 'bg-indigo-600 text-white'">状态与异常</button>
          <button @click="activeTab='latency'" class="px-4 py-2 rounded-lg" :class="activeTab==='latency' && 'bg-indigo-600 text-white'">耗时诊断</button>
        </div>
        <DashboardView
          @navigate="activeTab=$event"
          v-if="activeTab === 'dashboard'"
          :range="range"
          :host="host"
          :is-dark="isDark"
          :refresh-tick="refreshTick"
          @select-ip="selectedIP = $event"
          @select-host="selectHostFilter"
          @inspect-status="inspectStatusLogs"
        />
        <DomainsView
          v-else-if="activeTab === 'domains' || activeTab === 'certs'" :key="activeTab" :certificates="activeTab === 'certs'"
          :range="range"
          :refresh-tick="refreshTick"
          @select-ip="selectedIP = $event"
          @domains-updated="loadDomainsList"
        />
        <GeoIPView
          v-else-if="activeTab === 'geoip'"
          :range="range"
          :host="host"
          :is-dark="isDark"
          :refresh-tick="refreshTick"
          @select-ip="selectedIP = $event"
        />
        <StatusView
          v-else-if="activeTab === 'status'"
          :range="range"
          :host="host"
          :is-dark="isDark"
          :refresh-tick="refreshTick"
          @select-ip="selectedIP = $event"
        />
        <ClientsView
          v-else-if="activeTab === 'clients'"
          :range="range"
          :host="host"
          :is-dark="isDark"
          :refresh-tick="refreshTick"
        />
        <LatencyView
          v-else-if="activeTab === 'latency'"
          :range="range"
          :host="host"
          :is-dark="isDark"
          :refresh-tick="refreshTick"
          @select-ip="selectedIP = $event"
        />
        <TrafficView
          v-else-if="activeTab === 'traffic'"
          :range="range"
          :host="host"
          :is-dark="isDark"
          :refresh-tick="refreshTick"
          @select-ip="selectedIP = $event"
        />
        <BanCenterView v-else-if="activeTab === 'bans'" :refresh-tick="refreshTick" @select-ip="selectedIP = $event" />
        <Fail2banView v-else-if="activeTab === 'fail2ban'" :refresh-tick="refreshTick" @select-ip="selectedIP = $event" />
        <LogsView
          v-else-if="activeTab === 'logs'"
          :range="range"
          :host="host"
          :refresh-tick="refreshTick"
          :initial-query="logsInitialQuery"
          :initial-status="logsInitialStatus"
          @clear-initial-status="logsInitialStatus = ''"
          @clear-initial-query="logsInitialQuery = ''"
          @select-ip="selectedIP = $event"
        />
        <SettingsView v-else-if="activeTab === 'settings' || activeTab === 'whitelist'" :key="activeTab" :whitelist-only="activeTab === 'whitelist'" @logout="logout" />
      </main>
    </div>

    <IPDrawer
      v-if="selectedIP"
      :ip="selectedIP"
      :range="range"
      @close="selectedIP = null"
      @whitelist-updated="refreshTick++"
      @inspect-logs="inspectIPLogs"
    />
    <CommandPalette
      :open="paletteOpen"
      :nav-items="paletteNavItems"
      :domains="domainOptions"
      @close="paletteOpen = false"
      @navigate="activeTab = $event as TabKey"
      @select-host="onPaletteSelectHost"
      @select-ip="selectedIP = $event"
    />
  </div>
</template>
