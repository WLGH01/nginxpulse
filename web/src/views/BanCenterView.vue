<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  Ban, Infinity as InfinityIcon, Clock, ShieldCheck, ShieldAlert, AlertTriangle, X,
  Unlock, ArrowUpRight, Search, RefreshCw, Eye, Play, Trash2, Sparkles, CheckCircle2, AlertCircle
} from 'lucide-vue-next'
import Pagination from '../components/Pagination.vue'
import { apiFetch, createRequestGuard, isAbortError, formatFullTime, formatNum, ispBadgeClass } from '../lib/api'

const props = defineProps<{
  refreshTick: number
}>()

const emit = defineEmits<{
  (e: 'select-ip', ip: string): void
}>()

const loading = ref(true)
const items = ref<any[]>([])
const events = ref<any[]>([])
const whitelist = ref<string[]>([])
const resolvedDomains = ref<Record<string, string[]>>({})
const wlInput = ref('')
const currentIP = ref('')
const stats = ref<any>({
  active_total: 0,
  temp_count: 0,
  perm_count: 0,
  max_active_bans: 500,
  auto_bans_1h: 0,
  max_auto_bans_per_hour: 20,
  circuit_broken: false,
  rate_limited: false,
  capacity_pct: 0,
})

const rule = ref({
  enabled: true,
  window_minutes: 60,
  err_threshold: 100,
  min_error_rate_pct: 50,
  ignore_499: true,
  protect_admin_ips: true,
  max_active_bans: 500,
  max_auto_bans_per_hour: 20,
})

// Manual ban workbench
const banForm = ref({
  ip: '',
  ban_type: 'temp' as 'temp' | 'perm',
  duration_sec: 3600,
  reason: '',
})

// Preview (dry-run)
const previewLoading = ref(false)
const showPreview = ref(false)
const previewData = ref<any>(null)

// Table tabs, search & pagination
type ListTab = 'all' | 'perm' | 'temp' | 'events' | 'whitelist'
const listTab = ref<ListTab>('all')
const searchQ = ref('')
const page = ref(1)
const pageSize = ref(12)
watch([listTab, searchQ], () => { page.value = 1 })

const msg = ref('')
const err = ref('')
const busy = ref(false)

let ruleLoaded = false
const reqGuard = createRequestGuard()

async function load() {
  const { signal, isCurrent } = reqGuard.next()
  if (!items.value.length && loading.value) {
    loading.value = true
  }
  try {
    const [res, wlRes] = await Promise.all([
      apiFetch('/api/bans', { signal }),
      apiFetch('/api/whitelist', { signal }),
    ])
    if (!isCurrent()) return
    items.value = res.items || []
    events.value = res.events || []
    if (res.stats) stats.value = res.stats
    if (res.rule && !ruleLoaded) { rule.value = { ...rule.value, ...res.rule }; ruleLoaded = true }
    currentIP.value = res.current_ip || wlRes.current_ip || ''
    whitelist.value = wlRes.items || []
    resolvedDomains.value = wlRes.resolved_domains || {}
  } catch (e) {
    if (!isAbortError(e)) {
      // preserve current list on transient error
    }
  } finally {
    if (isCurrent()) loading.value = false
  }
}

onBeforeUnmount(() => {
  if (msgTimer) clearTimeout(msgTimer)
  reqGuard.cancel()
})

watch(() => props.refreshTick, load, { immediate: true })

let msgTimer: ReturnType<typeof setTimeout> | null = null

function notifySuccess(text: string) {
  err.value = ''
  msg.value = text
  if (msgTimer) clearTimeout(msgTimer)
  msgTimer = setTimeout(() => { msg.value = '' }, 4500)
}

function notifyErr(e: any, fallback = '操作失败') {
  msg.value = ''
  err.value = e?.message || fallback
}

async function submitManualBan() {
  const ip = banForm.value.ip.trim()
  if (!ip) return
  busy.value = true
  try {
    await apiFetch('/api/bans', {
      method: 'POST',
      body: JSON.stringify({
        ip,
        ban_type: banForm.value.ban_type,
        duration_sec: Number(banForm.value.duration_sec),
        reason: banForm.value.reason.trim(),
      }),
    })
    notifySuccess(
      banForm.value.ban_type === 'perm'
        ? `已永久封禁 IP: ${ip}`
        : `已临时封禁 IP: ${ip}`
    )
    banForm.value.ip = ''
    banForm.value.reason = ''
    await load()
  } catch (e: any) {
    notifyErr(e)
  } finally {
    busy.value = false
  }
}

async function unbanIP(ip: string, alsoWhitelist = false) {
  try {
    await apiFetch('/api/bans/unban', {
      method: 'POST',
      body: JSON.stringify({ ip, reason: alsoWhitelist ? '解封并加入白名单' : '手动解封' }),
    })
    if (alsoWhitelist) {
      await apiFetch('/api/whitelist/add', {
        method: 'POST',
        body: JSON.stringify({ ip }),
      })
      notifySuccess(`已解封 ${ip} 并加入白名单（仍记录状态码，不再触发封禁）`)
    } else {
      notifySuccess(`已解除面板封禁 ${ip}，独立 Jail 不变`)
    }
    await load()
  } catch (e: any) {
    notifyErr(e)
  }
}

async function convertBan(ip: string, banType: 'perm' | 'temp') {
  try {
    await apiFetch('/api/bans/convert', {
      method: 'POST',
      body: JSON.stringify({ ip, ban_type: banType, duration_sec: 3600 }),
    })
    notifySuccess(banType === 'perm' ? `已将 ${ip} 升级为永久封禁` : `已将 ${ip} 转为临时封禁 (1 小时)`)
    await load()
  } catch (e: any) {
    notifyErr(e)
  }
}

async function saveRule() {
  busy.value = true
  try {
    const res = await apiFetch('/api/bans/rule', {
      method: 'PUT',
      body: JSON.stringify({
        enabled: !!rule.value.enabled,
        window_minutes: Number(rule.value.window_minutes),
        err_threshold: Number(rule.value.err_threshold),
        min_error_rate_pct: Number(rule.value.min_error_rate_pct),
        ignore_499: !!rule.value.ignore_499,
        protect_admin_ips: !!rule.value.protect_admin_ips,
        max_active_bans: Number(rule.value.max_active_bans),
        max_auto_bans_per_hour: Number(rule.value.max_auto_bans_per_hour),
      }),
    })
    if (res.rule) rule.value = res.rule
    notifySuccess('自动封禁规则与防过封保护参数已保存')
    await load()
  } catch (e: any) {
    notifyErr(e)
  } finally {
    busy.value = false
  }
}

function applyPreset(mode: 'lenient' | 'balanced' | 'strict') {
  if (mode === 'lenient') {
    rule.value.window_minutes = 60
    rule.value.err_threshold = 100
    rule.value.min_error_rate_pct = 50
    rule.value.ignore_499 = true
    rule.value.max_active_bans = 500
    rule.value.max_auto_bans_per_hour = 20
  } else if (mode === 'balanced') {
    rule.value.window_minutes = 30
    rule.value.err_threshold = 50
    rule.value.min_error_rate_pct = 60
    rule.value.ignore_499 = true
    rule.value.max_active_bans = 500
    rule.value.max_auto_bans_per_hour = 30
  } else {
    rule.value.window_minutes = 15
    rule.value.err_threshold = 30
    rule.value.min_error_rate_pct = 60
    rule.value.ignore_499 = true
    rule.value.max_active_bans = 800
    rule.value.max_auto_bans_per_hour = 40
  }
}

async function previewRule() {
  previewLoading.value = true
  showPreview.value = true
  try {
    previewData.value = await apiFetch('/api/bans/preview', {method:'POST',body:JSON.stringify(rule.value)})
  } catch (e: any) {
    notifyErr(e)
  } finally {
    previewLoading.value = false
  }
}

async function runEvaluateNow() {
  if (!confirm('立即执行已保存的规则？可能产生永久封禁，未保存的预演参数不会生效。')) return
  busy.value = true
  try {
    const res = await apiFetch('/api/bans/evaluate', { method: 'POST' })
    const count = res.banned?.length || 0
    if (res.skipped_reason) {
      notifySuccess(`本轮新增封禁 ${count} 个 IP（${res.skipped_reason}）`)
    } else {
      notifySuccess(count > 0 ? `本轮自动封禁 ${count} 个 IP: ${res.banned.join(', ')}` : '扫描完成，当前没有超出阈值的非白名单 IP')
    }
    showPreview.value = false
    await load()
  } catch (e: any) {
    notifyErr(e)
  } finally {
    busy.value = false
  }
}

async function addWhitelistEntry(entry?: string) {
  const target = (entry ?? wlInput.value).trim()
  if (!target) return
  try {
    const res = await apiFetch('/api/whitelist/add', {
      method: 'POST',
      body: JSON.stringify({ ip: target }),
    })
    whitelist.value = res.items || []
    resolvedDomains.value = res.resolved_domains || {}
    if (!entry) wlInput.value = ''
    notifySuccess(`已将 ${target} 加入白名单（仍记录状态码，免报错刷屏与自动封禁）`)
  } catch (e: any) {
    notifyErr(e)
  }
}

async function removeWhitelistEntry(entry: string) {
  try {
    const res = await apiFetch('/api/whitelist/remove', {
      method: 'POST',
      body: JSON.stringify({ ip: entry }),
    })
    whitelist.value = res.items || []
    resolvedDomains.value = res.resolved_domains || {}
    notifySuccess(`已将 ${entry} 移出白名单`)
  } catch (e: any) {
    notifyErr(e)
  }
}

function formatWhitelistEntry(entry: string): string {
  if (entry.startsWith('geo:')) return `地区段: ${entry.slice(4).replace('/', ' · ')}`
  const ips = resolvedDomains.value[entry]
  if (ips && ips.length) return `${entry} → ${ips.join(', ')}`
  return entry
}

async function whitelistPreviewIP(ip: string) {
  try {
    await apiFetch('/api/whitelist/add', { method: 'POST', body: JSON.stringify({ ip }) })
    notifySuccess(`已将 ${ip} 加入白名单，已从预演候选中豁免`)
    await previewRule()
  } catch (e: any) {
    notifyErr(e)
  }
}

async function runCleanup(mode: 'expired' | 'temp' | 'auto_perm') {
  const label = mode === 'expired' ? '清理已过期记录' : mode === 'temp' ? '解除全部临时封禁' : '撤销全部自动永封'
  if (mode !== 'expired' && !confirm(`确认执行「${label}」？`)) return
  try {
    const res = await apiFetch('/api/bans/cleanup', {
      method: 'POST',
      body: JSON.stringify({ mode }),
    })
    notifySuccess(`${label}完成，共处理 ${res.cleaned ?? 0} 条记录`)
    await load()
  } catch (e: any) {
    notifyErr(e)
  }
}

function fmtRemaining(expiresAt: number): string {
  if (!expiresAt) return '永久有效'
  const diff = expiresAt - Math.floor(Date.now() / 1000)
  if (diff <= 0) return '即将过期'
  if (diff >= 86400) return `剩余 ${Math.floor(diff / 86400)} 天 ${Math.floor((diff % 86400) / 3600)} 小时`
  if (diff >= 3600) return `剩余 ${Math.floor(diff / 3600)} 小时 ${Math.floor((diff % 3600) / 60)} 分`
  return `剩余 ${Math.max(1, Math.ceil(diff / 60))} 分钟`
}

const filteredItems = computed(() => {
  let list = items.value
  if (listTab.value === 'perm') list = list.filter((i) => i.ban_type === 'perm')
  if (listTab.value === 'temp') list = list.filter((i) => i.ban_type === 'temp')
  const q = searchQ.value.trim().toLowerCase()
  if (!q) return list
  return list.filter(
    (i) =>
      i.ip.toLowerCase().includes(q) ||
      (i.reason || '').toLowerCase().includes(q) ||
      (i.location || '').toLowerCase().includes(q)
  )
})

const filteredEvents = computed(() => {
  const q = searchQ.value.trim().toLowerCase()
  if (!q) return events.value
  return events.value.filter(
    (e) => e.ip.toLowerCase().includes(q) || (e.reason || '').toLowerCase().includes(q)
  )
})

const activeRows = computed(() => (listTab.value === 'events' ? filteredEvents.value : filteredItems.value))
const pagedRows = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return activeRows.value.slice(start, start + pageSize.value)
})

const capacityBarClass = computed(() => {
  if (stats.value.capacity_pct >= 85) return 'bg-rose-500'
  if (stats.value.capacity_pct >= 60) return 'bg-amber-500'
  return 'bg-emerald-500'
})
</script>

<template>
  <div class="space-y-4">
    <!-- Feedback & Circuit Breaker Alerts -->
    <div v-if="stats.circuit_broken" class="flex items-center justify-between gap-3 px-4 py-3 rounded-xl text-xs bg-rose-500/10 border border-rose-500/30 text-rose-300">
      <div class="flex items-center gap-2">
        <AlertTriangle class="w-4 h-4 text-rose-400 shrink-0" />
        <span><strong>已触发防过封熔断：</strong>当前活跃封禁数 ({{ stats.active_total }}/{{ stats.max_active_bans }}) 已达上限，自动封禁与新增封禁已暂停，请先清理旧记录或调高上限。</span>
      </div>
      <button @click="runCleanup('temp')" class="px-2.5 py-1 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 shrink-0 cursor-pointer">
        清理临时封禁
      </button>
    </div>

    <div v-if="msg" class="flex items-center justify-between gap-2 px-4 py-2.5 rounded-xl text-xs bg-emerald-500/10 border border-emerald-500/25 text-emerald-400">
      <div class="flex items-center gap-2 min-w-0">
        <CheckCircle2 class="w-4 h-4 shrink-0" /> <span>{{ msg }}</span>
      </div>
      <button @click="msg = ''" class="p-0.5 rounded hover:bg-emerald-500/20 cursor-pointer shrink-0"><X class="w-3.5 h-3.5" /></button>
    </div>
    <div v-if="err" class="flex items-center justify-between gap-2 px-4 py-2.5 rounded-xl text-xs bg-rose-500/10 border border-rose-500/25 text-rose-400">
      <div class="flex items-center gap-2 min-w-0">
        <AlertCircle class="w-4 h-4 shrink-0" /> <span>{{ err }}</span>
      </div>
      <button @click="err = ''" class="p-0.5 rounded hover:bg-rose-500/20 cursor-pointer shrink-0"><X class="w-3.5 h-3.5" /></button>
    </div>

    <!-- Top KPI & Anti-Overbanning Gauge Strip -->
    <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      <div class="bento-card p-5 flex flex-col justify-between">
        <div class="flex items-center justify-between text-xs text-[var(--text-secondary)]">
          <span>活跃封禁容量水位</span>
          <span
            class="mono-num px-2 py-0.5 rounded-full text-[11px] border"
            :class="stats.circuit_broken
              ? 'bg-rose-500/15 text-rose-400 border-rose-500/25'
              : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'"
          >
            {{ stats.circuit_broken ? '已熔断' : `${stats.capacity_pct}%` }}
          </span>
        </div>
        <div class="mt-2">
          <div class="mono-num text-2xl font-semibold">
            {{ formatNum(stats.active_total) }}
            <span class="text-xs font-normal text-[var(--text-muted)]">/ {{ formatNum(stats.max_active_bans) }} 上限</span>
          </div>
          <div class="mt-2.5 h-1.5 rounded-full bg-[var(--bg-elevated)] overflow-hidden">
            <div class="h-full rounded-full transition-all duration-300" :class="capacityBarClass" :style="{ width: `${Math.min(100, stats.capacity_pct)}%` }"></div>
          </div>
        </div>
      </div>

      <div class="bento-card p-5 flex flex-col justify-between">
        <div class="flex items-center justify-between text-xs text-[var(--text-secondary)]">
          <span>正常封禁（临时到期）</span>
          <Clock class="w-4 h-4 text-amber-400" />
        </div>
        <div class="mt-2">
          <div class="mono-num text-2xl font-semibold text-amber-400">{{ formatNum(stats.temp_count) }}</div>
          <div class="mt-1.5 text-[11px] text-[var(--text-muted)]">到达预设时长后自动解封并移出拦截</div>
        </div>
      </div>

      <div class="bento-card p-5 flex flex-col justify-between">
        <div class="flex items-center justify-between text-xs text-[var(--text-secondary)]">
          <span>永久封禁（永封）</span>
          <InfinityIcon class="w-4 h-4 text-rose-400" />
        </div>
        <div class="mt-2">
          <div class="mono-num text-2xl font-semibold text-rose-400">{{ formatNum(stats.perm_count) }}</div>
          <div class="mt-1.5 text-[11px] text-[var(--text-muted)]">持久化写入 Nginx 拦截层，重启不失效</div>
        </div>
      </div>

      <div class="bento-card p-5 flex flex-col justify-between">
        <div class="flex items-center justify-between text-xs text-[var(--text-secondary)]">
          <span>网站自动封禁</span>
          <span
            class="px-2 py-0.5 rounded-full text-[11px] border"
            :class="rule.enabled
              ? (stats.rate_limited ? 'bg-amber-500/15 text-amber-400 border-amber-500/25' : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/25')
              : 'bg-zinc-500/15 text-zinc-400 border-zinc-500/25'"
          >
            {{ !rule.enabled ? '已关闭' : stats.rate_limited ? '小时限流中' : '运行中' }}
          </span>
        </div>
        <div class="mt-2">
          <div class="mono-num text-2xl font-semibold">
            {{ stats.auto_bans_1h }}
            <span class="text-xs font-normal text-[var(--text-muted)]">/ {{ stats.max_auto_bans_per_hour }} 每小时限额</span>
          </div>
          <div class="mt-1.5 text-[11px] text-[var(--text-muted)]">每 30s 检查一次 · 白名单/内网/管理员免疫</div>
        </div>
      </div>
    </div>

    <!-- Dual Workbench: Manual Ban (Normal vs Perm) + Lenient Auto-Perm Rule -->
    <div class="grid grid-cols-1 xl:grid-cols-5 gap-4">
      <!-- Left (2 cols): Manual Ban Workbench -->
      <div class="bento-card p-5 xl:col-span-2 flex flex-col justify-between space-y-4">
        <div class="space-y-3">
          <div class="flex items-center justify-between">
            <div>
              <h3 class="text-sm font-semibold flex items-center gap-1.5">
                <Ban class="w-4 h-4 text-rose-400" /> 手动 IP 封禁工作台
              </h3>
              <p class="text-xs text-[var(--text-muted)] mt-0.5">区分「临时封禁」与「永久封禁」，支持随时互转</p>
            </div>
            <span v-if="currentIP" class="mono-num text-[11px] px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              本机 {{ currentIP }} 受保护
            </span>
          </div>

          <!-- Mode Selector -->
          <div class="grid grid-cols-2 gap-2 p-1 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs">
            <button
              @click="banForm.ban_type = 'temp'"
              class="flex items-center justify-center gap-1.5 py-2 rounded-lg font-medium transition cursor-pointer"
              :class="banForm.ban_type === 'temp'
                ? 'bg-amber-500 text-white shadow-xs'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'"
            >
              <Clock class="w-3.5 h-3.5" /> 正常封禁（临时）
            </button>
            <button
              @click="banForm.ban_type = 'perm'"
              class="flex items-center justify-center gap-1.5 py-2 rounded-lg font-medium transition cursor-pointer"
              :class="banForm.ban_type === 'perm'
                ? 'bg-rose-600 text-white shadow-xs'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'"
            >
              <InfinityIcon class="w-3.5 h-3.5" /> 永久封禁（永封）
            </button>
          </div>

          <div class="space-y-3 text-xs">
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">目标 IP 地址</label>
              <input
                v-model="banForm.ip"
                @keyup.enter="submitManualBan"
                placeholder="输入公网 IP，例如 192.0.2.46"
                class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div v-if="banForm.ban_type === 'temp'">
              <label class="block text-[var(--text-secondary)] mb-1">封禁时长（到期自动解封）</label>
              <div class="grid grid-cols-5 gap-1.5">
                <button
                  v-for="opt in [
                    { label: '10分钟', sec: 600 },
                    { label: '1小时', sec: 3600 },
                    { label: '6小时', sec: 21600 },
                    { label: '24小时', sec: 86400 },
                    { label: '7天', sec: 604800 },
                  ]"
                  :key="opt.sec"
                  @click="banForm.duration_sec = opt.sec"
                  class="py-1.5 rounded-lg border text-[11px] transition cursor-pointer"
                  :class="banForm.duration_sec === opt.sec
                    ? 'bg-amber-500/20 text-amber-400 border-amber-500/40 font-medium'
                    : 'bg-[var(--bg-elevated)] border-[var(--border-subtle)] text-[var(--text-secondary)]'"
                >
                  {{ opt.label }}
                </button>
              </div>
            </div>

            <div v-else class="px-3 py-2 rounded-xl bg-rose-500/10 border border-rose-500/20 text-[11px] text-rose-300">
              手动封禁对全部站点生效，包含 MCP。独立 Fail2ban 分组需在对应页面解封。
            </div>

            <div>
              <label class="block text-[var(--text-secondary)] mb-1">封禁备注（可选）</label>
              <input
                v-model="banForm.reason"
                placeholder="例如：恶意扫描 .env / 高频爆破"
                class="w-full px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:border-indigo-500 focus:outline-none"
              />
            </div>
          </div>
        </div>

        <button
          @click="submitManualBan"
          :disabled="busy || !banForm.ip.trim()"
          class="w-full py-2.5 rounded-xl text-xs font-medium text-white transition cursor-pointer disabled:opacity-50"
          :class="banForm.ban_type === 'perm' ? 'bg-rose-600 hover:bg-rose-500' : 'bg-amber-600 hover:bg-amber-500'"
        >
          {{ banForm.ban_type === 'perm' ? '立即永久封禁此 IP' : '执行临时封禁' }}
        </button>
      </div>

      <!-- Right (3 cols): Lenient Auto-Perm Rule + Safeguards -->
      <div class="bento-card p-5 xl:col-span-3 space-y-4">
        <div class="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 class="text-sm font-semibold flex items-center gap-1.5">
              <ShieldAlert class="w-4 h-4 text-indigo-400" /> 网站自动封禁规则
            </h3>
            <p class="text-xs text-[var(--text-muted)] mt-0.5">
              敏感文件探测累计 3 次永封。登录接口 5 分钟内失败 6 次先封 1 小时，24 小时内再次触发永封。高频 404 按下方阈值处理。独立 MCP 入口和 MCP 路径不参与。手动解除后冷却 1 小时。</p>
          </div>
          <label class="inline-flex items-center gap-2 px-3 py-1.5 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs cursor-pointer select-none">
            <input v-model="rule.enabled" type="checkbox" class="accent-indigo-500" />
            <span class="font-medium">{{ rule.enabled ? '自动封禁已启用' : '自动封禁已暂停' }}</span>
          </label>
        </div>

        <!-- Presets -->
        <div class="flex flex-wrap items-center gap-2 text-[11px]">
          <span class="text-[var(--text-muted)] flex items-center gap-1"><Sparkles class="w-3.5 h-3.5 text-amber-400" /> 规则预设：</span>
          <button @click="applyPreset('lenient')" class="px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/25 hover:bg-emerald-500/20 cursor-pointer">
            宽松推荐（60分 · ≥100次 · ≥50%错误率）
          </button>
          <button @click="applyPreset('balanced')" class="px-2.5 py-1 rounded-full bg-[var(--bg-elevated)] text-[var(--text-secondary)] border border-[var(--border-subtle)] hover:border-[var(--border-hover)] cursor-pointer">
            标准防护（30分 · ≥50次 · ≥60%）
          </button>
          <button @click="applyPreset('strict')" class="px-2.5 py-1 rounded-full bg-[var(--bg-elevated)] text-[var(--text-secondary)] border border-[var(--border-subtle)] hover:border-[var(--border-hover)] cursor-pointer">
            严格模式（15分 · ≥30次 · ≥60%）
          </button>
        </div>

        <!-- Rule Parameters Grid -->
        <div class="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">统计时间窗（分钟）</label>
            <input v-model="rule.window_minutes" type="number" min="5" max="1440" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">404 触发阈值（次）</label>
            <input v-model="rule.err_threshold" type="number" min="10" max="50000" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">最低 404 占比（%）</label>
            <input v-model="rule.min_error_rate_pct" type="number" min="0" max="100" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">全局活跃封禁上限（防过封）</label>
            <input v-model="rule.max_active_bans" type="number" min="20" max="5000" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">每小时最多自动封禁（个/h）</label>
            <input v-model="rule.max_auto_bans_per_hour" type="number" min="1" max="500" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div class="flex flex-col justify-end gap-1.5 pb-1">
            <label class="inline-flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)] cursor-pointer select-none">
              499 和 5xx 不触发封禁</label>
            <label class="inline-flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)] cursor-pointer select-none">
              <input v-model="rule.protect_admin_ips" type="checkbox" class="accent-emerald-500" /> 保护管理员近期登录 IP
            </label>
          </div>
        </div>

        <div class="p-3 rounded-xl bg-[var(--bg-elevated)]/60 border border-[var(--border-subtle)] text-[11px] text-[var(--text-secondary)] leading-relaxed">
          生效逻辑：当非白名单公网 IP 在最近 <span class="mono-num font-semibold text-[var(--text-primary)]">{{ rule.window_minutes }}</span> 分钟内累计产生
          <span class="mono-num font-semibold text-rose-400">≥ {{ rule.err_threshold }}</span> 次 404，且占比
          <span class="mono-num font-semibold text-amber-400">≥ {{ rule.min_error_rate_pct }}%</span> 时直接永封；单小时超过
          <span class="mono-num font-semibold">{{ rule.max_auto_bans_per_hour }}</span> 个或总封禁达
          <span class="mono-num font-semibold">{{ rule.max_active_bans }}</span> 个时自动熔断。
        </div>

        <div class="flex flex-wrap items-center gap-2 text-xs">
          <button @click="saveRule" :disabled="busy" class="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-medium cursor-pointer">
            保存规则
          </button>
          <button @click="previewRule" :disabled="previewLoading" class="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-indigo-500/40 cursor-pointer">
            <Eye class="w-3.5 h-3.5 text-indigo-400" /> {{ previewLoading ? '预演中...' : '预演命中 IP（不执行）' }}
          </button>
          <button @click="runEvaluateNow" :disabled="busy" class="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-rose-500/15 text-rose-400 border border-rose-500/25 hover:bg-rose-500/25 cursor-pointer">
            <Play class="w-3.5 h-3.5" /> 立即扫描并执行
          </button>
        </div>

        <!-- Dry-Run Preview Panel -->
        <div v-if="showPreview" class="p-3.5 rounded-xl bg-[var(--bg-canvas)] border border-indigo-500/30 space-y-2.5 text-xs">
          <div class="flex items-center justify-between">
            <span class="font-medium text-indigo-400">
              规则预演结果：当前有 {{ previewData?.candidates?.length || 0 }} 个非白名单 IP 符合自动封禁条件
            </span>
            <button @click="showPreview = false" class="text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer">收起</button>
          </div>
          <div v-if="previewData?.candidates?.length" class="space-y-1.5 max-h-48 overflow-y-auto">
            <div
              v-for="c in previewData.candidates"
              :key="c.ip"
              class="flex flex-wrap items-center justify-between gap-2 p-2 rounded-lg bg-[var(--bg-elevated)]"
            >
              <div class="flex items-center gap-2 min-w-0">
                <button @click="emit('select-ip', c.ip)" class="mono-num font-semibold text-indigo-400 hover:underline cursor-pointer">{{ c.ip }}</button>
                <span class="text-[11px] text-[var(--text-muted)]">{{ c.location }}</span>
                <span class="mono-num text-[11px] text-rose-400">{{ c.reason }} · {{ c.ban_type === 'temp' ? '临封 1 小时' : '永封' }}</span>
                <span v-if="c.sample_uri" class="mono-num text-[11px] text-[var(--text-muted)] truncate max-w-[180px]">{{ c.sample_uri }}</span>
              </div>
              <button
                @click="whitelistPreviewIP(c.ip)"
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/25 text-[11px] cursor-pointer"
              >
                <ShieldCheck class="w-3 h-3" /> 豁免加白名单
              </button>
            </div>
          </div>
          <div v-else class="text-[11px] text-[var(--text-muted)]">当前时间窗内无触发阈值的 IP，安全平稳。</div>
        </div>
      </div>
    </div>

    <!-- Active Ban List & Audit Events -->
    <div class="bento-card overflow-hidden">
      <div class="p-4 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
        <div class="inline-flex rounded-xl p-1 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs">
          <button
            @click="listTab = 'all'"
            class="px-3 py-1.5 rounded-lg font-medium transition cursor-pointer"
            :class="listTab === 'all' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)]'"
          >
            全部生效 ({{ items.length }})
          </button>
          <button
            @click="listTab = 'perm'"
            class="px-3 py-1.5 rounded-lg font-medium transition cursor-pointer"
            :class="listTab === 'perm' ? 'bg-rose-600 text-white' : 'text-[var(--text-secondary)]'"
          >
            永久封禁 ({{ stats.perm_count }})
          </button>
          <button
            @click="listTab = 'temp'"
            class="px-3 py-1.5 rounded-lg font-medium transition cursor-pointer"
            :class="listTab === 'temp' ? 'bg-amber-600 text-white' : 'text-[var(--text-secondary)]'"
          >
            临时封禁 ({{ stats.temp_count }})
          </button>
          <button
            @click="listTab = 'events'"
            class="px-3 py-1.5 rounded-lg font-medium transition cursor-pointer"
            :class="listTab === 'events' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)]'"
          >
            封禁审计日志 ({{ events.length }})
          </button>
          <button
            @click="listTab = 'whitelist'"
            class="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg font-medium transition cursor-pointer"
            :class="listTab === 'whitelist' ? 'bg-emerald-600 text-white' : 'text-emerald-400 hover:bg-emerald-500/10'"
          >
            <ShieldCheck class="w-3.5 h-3.5" /> IP 白名单 ({{ whitelist.length }})
          </button>
        </div>

        <div v-if="listTab !== 'whitelist'" class="flex flex-wrap items-center gap-2 text-xs">
          <div class="relative">
            <Search class="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              v-model="searchQ"
              placeholder="搜索 IP / 归属地 / 原因"
              class="pl-8 pr-3 py-1.5 w-48 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"
            />
          </div>
          <button @click="runCleanup('expired')" class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--border-hover)] cursor-pointer">
            <RefreshCw class="w-3.5 h-3.5" /> 清理过期
          </button>
          <button
            v-if="stats.temp_count > 0"
            @click="runCleanup('temp')"
            class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-amber-500/10 text-amber-400 border border-amber-500/25 hover:bg-amber-500/20 cursor-pointer"
          >
            <Trash2 class="w-3.5 h-3.5" /> 清空临时封禁
          </button>
          <button
            v-if="items.some((i) => i.source === 'auto_rule')"
            @click="runCleanup('auto_perm')"
            class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-rose-500/10 text-rose-400 border border-rose-500/25 hover:bg-rose-500/20 cursor-pointer"
          >
            <Trash2 class="w-3.5 h-3.5" /> 撤销自动永封
          </button>
        </div>
      </div>

      <!-- Table: Active Bans -->
      <div v-if="listTab === 'whitelist'" class="p-5 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 class="text-sm font-semibold flex items-center gap-1.5">
              <ShieldCheck class="w-4 h-4 text-emerald-400" /> 白名单管理（免封禁 · 免报错刷屏 · 仍记录状态码）
            </h3>
            <p class="text-xs text-[var(--text-muted)] mt-0.5">
              支持单 IP、CIDR 网段、动态域名（每 2 分钟自动刷新解析）及地区运营商规则（如 geo:省份/运营商）。
            </p>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button
              v-if="currentIP"
              @click="addWhitelistEntry(currentIP)"
              :disabled="whitelist.includes(currentIP)"
              class="px-3 py-1.5 rounded-xl text-xs font-medium border transition cursor-pointer disabled:opacity-50 disabled:cursor-default"
              :class="whitelist.includes(currentIP)
                ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                : 'bg-emerald-600 hover:bg-emerald-500 text-white border-emerald-500'"
            >
              {{ whitelist.includes(currentIP) ? `当前 IP (${currentIP}) 已在白名单` : `+ 一键添加当前 IP (${currentIP})` }}
            </button>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-2 text-xs">
          <input
            v-model="wlInput"
            @keyup.enter="addWhitelistEntry()"
            placeholder="输入 IP / CIDR / 动态域名 / 地区段（支持逗号或空格分隔多个）"
            class="flex-1 min-w-[240px] mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:border-emerald-500 focus:outline-none"
          />
          <button @click="addWhitelistEntry()" class="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-medium cursor-pointer">
            加入白名单
          </button>
        </div>

        <div v-if="whitelist.length" class="flex flex-wrap gap-2">
          <span
            v-for="entry in whitelist"
            :key="entry"
            class="inline-flex items-center gap-2 px-3 py-1.5 rounded-full text-xs mono-num border"
            :class="entry.startsWith('geo:')
              ? 'bg-indigo-500/10 text-indigo-400 border-indigo-500/25'
              : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'"
          >
            {{ formatWhitelistEntry(entry) }}
            <button @click="removeWhitelistEntry(entry)" class="hover:text-rose-400 cursor-pointer" title="移出白名单">✕</button>
          </span>
        </div>
        <div v-else class="text-xs text-[var(--text-muted)] py-4 text-center">暂未配置白名单条目</div>
      </div>

      <div v-else-if="listTab !== 'events'" class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
            <tr>
              <th class="py-3 px-4 font-medium">封禁 IP / 归属地</th>
              <th class="py-3 px-4 font-medium">封禁级别</th>
              <th class="py-3 px-4 font-medium">触发原因与来源</th>
              <th class="py-3 px-4 font-medium">剩余有效期</th>
              <th class="py-3 px-4 font-medium text-right">操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <tr v-for="row in pagedRows" :key="row.ip" class="hover:bg-[var(--bg-elevated)]/40">
              <td class="py-3 px-4 whitespace-nowrap">
                <button @click="emit('select-ip', row.ip)" class="mono-num font-semibold text-indigo-400 hover:underline inline-flex items-center gap-1 cursor-pointer">
                  {{ row.ip }} <ArrowUpRight class="w-3 h-3 opacity-60" />
                </button>
                <div class="mt-0.5 flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
                  <span>{{ row.location || '未知' }}</span>
                  <span v-if="row.isp" class="px-1.5 py-0.2 rounded border text-[10px]" :class="ispBadgeClass(row.isp)">{{ row.isp }}</span>
                </div>
              </td>
              <td class="py-3 px-4 whitespace-nowrap">
                <span
                  v-if="row.ban_type === 'perm'"
                  class="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-rose-500/15 text-rose-400 border border-rose-500/25"
                >
                  <InfinityIcon class="w-3 h-3" /> 永久封禁
                </span>
                <span
                  v-else
                  class="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-amber-500/15 text-amber-400 border border-amber-500/25"
                >
                  <Clock class="w-3 h-3" /> 临时封禁
                </span>
              </td>
              <td class="py-3 px-4">
                <div class="flex items-center gap-1.5">
                  <span
                    class="px-1.5 py-0.2 rounded text-[10px] border"
                    :class="row.source === 'auto_rule'
                      ? 'bg-indigo-500/10 text-indigo-400 border-indigo-500/25'
                      : row.source === 'fail2ban'
                        ? 'bg-violet-500/10 text-violet-400 border-violet-500/25'
                        : 'bg-zinc-500/10 text-[var(--text-secondary)] border-[var(--border-subtle)]'"
                  >
                    {{ row.source === 'auto_rule' ? '网站自动规则' : row.source === 'fail2ban' ? 'Fail2ban' : '手动操作' }}
                  </span>
                  <span class="text-[var(--text-primary)]">{{ row.reason || '-' }}</span>
                </div>
                <div class="text-[11px] text-[var(--text-muted)] mono-num mt-0.5">
                  创建于 {{ formatFullTime(row.created_at) }}
                </div>
              </td>
              <td class="py-3 px-4 mono-num whitespace-nowrap" :class="row.ban_type === 'perm' ? 'text-rose-400 font-medium' : 'text-[var(--text-secondary)]'">
                {{ fmtRemaining(row.expires_at) }}
              </td>
              <td class="py-3 px-4 text-right whitespace-nowrap">
                <div class="inline-flex items-center gap-1.5">
                  <button
                    v-if="row.ban_type === 'temp'"
                    @click="convertBan(row.ip, 'perm')"
                    class="px-2 py-1 rounded-lg text-[11px] bg-rose-500/15 text-rose-400 border border-rose-500/25 hover:bg-rose-500/25 cursor-pointer"
                  >
                    转为永封
                  </button>
                  <button
                    v-else
                    @click="convertBan(row.ip, 'temp')"
                    class="px-2 py-1 rounded-lg text-[11px] bg-amber-500/10 text-amber-400 border border-amber-500/25 hover:bg-amber-500/20 cursor-pointer"
                  >
                    改为临时
                  </button>
                  <button
                    @click="unbanIP(row.ip, false)"
                    class="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] bg-emerald-500/15 text-emerald-400 border border-emerald-500/25 hover:bg-emerald-500/25 cursor-pointer"
                  >
                    <Unlock class="w-3 h-3" /> 解封
                  </button>
                  <button
                    @click="unbanIP(row.ip, true)"
                    class="px-2 py-1 rounded-lg text-[11px] bg-[var(--bg-elevated)] text-[var(--text-secondary)] border border-[var(--border-subtle)] hover:border-emerald-500/40 hover:text-emerald-400 cursor-pointer"
                    title="解封并加入系统白名单"
                  >
                    +白名单
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="!pagedRows.length">
              <td colspan="5" class="py-12 text-center text-[var(--text-muted)]">当前条件下暂无封禁中的 IP</td>
            </tr>
          </tbody>
        </table>
      </div>

      <!-- Table: Audit Events -->
      <div v-else class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
            <tr>
              <th class="py-3 px-4 font-medium">时间</th>
              <th class="py-3 px-4 font-medium">动作</th>
              <th class="py-3 px-4 font-medium">目标 IP</th>
              <th class="py-3 px-4 font-medium">说明</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <tr v-for="ev in pagedRows" :key="ev.id" class="hover:bg-[var(--bg-elevated)]/40">
              <td class="py-2.5 px-4 mono-num text-[var(--text-muted)] whitespace-nowrap">{{ formatFullTime(ev.created_at) }}</td>
              <td class="py-2.5 px-4 whitespace-nowrap">
                <span
                  class="px-2 py-0.5 rounded-full text-[11px] font-medium"
                  :class="ev.action === 'auto_perm' || ev.action === 'ban_perm'
                    ? 'bg-rose-500/15 text-rose-400'
                    : ev.action === 'ban_temp'
                      ? 'bg-amber-500/15 text-amber-400'
                      : 'bg-emerald-500/15 text-emerald-400'"
                >
                  {{
                    ev.action === 'auto_temp' ? '自动临封' : ev.action === 'auto_perm' ? '自动永封' :
                    ev.action === 'ban_perm' ? '手动永封' :
                    ev.action === 'ban_temp' ? '临时封禁' :
                    ev.action === 'expire' ? '到期解封' :
                    ev.action === 'prune' ? '批量清理' : '手动解封'
                  }}
                </span>
              </td>
              <td class="py-2.5 px-4 mono-num">
                <button v-if="ev.ip !== '*'" @click="emit('select-ip', ev.ip)" class="text-indigo-400 hover:underline cursor-pointer">{{ ev.ip }}</button>
                <span v-else class="text-[var(--text-muted)]">批量操作</span>
              </td>
              <td class="py-2.5 px-4 text-[var(--text-secondary)]">{{ ev.reason }}</td>
            </tr>
            <tr v-if="!pagedRows.length">
              <td colspan="4" class="py-12 text-center text-[var(--text-muted)]">暂无封禁审计记录</td>
            </tr>
          </tbody>
        </table>
      </div>

      <Pagination v-if="listTab !== 'whitelist'" :total="activeRows.length" v-model:page="page" v-model:page-size="pageSize" :sizes="[12, 24, 50]" />
    </div>
  </div>
</template>
