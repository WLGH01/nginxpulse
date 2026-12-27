<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  ShieldCheck, ShieldAlert, Ban, Unlock, RefreshCw, Edit3, Plus,
  CheckCircle2, AlertCircle, Eye, Search, Crosshair, ScrollText
} from 'lucide-vue-next'
import Pagination from '../components/Pagination.vue'
import { apiFetch, createRequestGuard, isAbortError, formatNum, ispBadgeClass } from '../lib/api'

const props = defineProps<{
  refreshTick: number
}>()

const emit = defineEmits<{
  (e: 'select-ip', ip: string): void
}>()

type SubTab = 'jails' | 'candidates' | 'events'
const subTab = ref<SubTab>('jails')

const data = ref<any>(null)
const candidates = ref<any[]>([])
const events = ref<any[]>([])
const loading = ref(true)
const msg = ref('')
const err = ref('')
const reloading = ref(false)

// Manual Ban form
const banIP = ref('')
const banJail = ref('npm-auth')
const banType = ref<'temp' | 'perm'>('temp')

// Per-jail banned IP search & pagination
const jailSearch = ref<Record<string, string>>({})
const jailPage = ref<Record<string, number>>({})
const BAN_PAGE_SIZE = 12

// Candidates search & pagination
const candSearch = ref('')
const candPage = ref(1)
const candPageSize = ref(10)
watch(candSearch, () => { candPage.value = 1 })

// Events filter & pagination
const evSearch = ref('')
const evAction = ref('')
const evPage = ref(1)
const evPageSize = ref(15)
watch([evSearch, evAction], () => { evPage.value = 1 })

// Filter/Config preview modal
const showFilterModal = ref(false)
const filterPreviewTitle = ref('')
const filterPreviewText = ref('')

// Edit Jail modal
const showEdit = ref(false)
const editForm = ref({
  name: '',
  description: '',
  enabled: true,
  filter: '',
  logpath: '',
  port: '80,443',
  maxretry: 5,
  findtime: '10m',
  bantime: '1h',
  ignoreip: '127.0.0.1/8 ::1',
  backend: '',
})

const reqGuard = createRequestGuard()

async function load() {
  const { signal, isCurrent } = reqGuard.next()
  if (!data.value) loading.value = true
  try {
    const [st, cd, ev] = await Promise.all([
      apiFetch('/api/fail2ban/status', { signal }),
      apiFetch('/api/fail2ban/candidates', { signal }),
      apiFetch('/api/fail2ban/events', { signal }),
    ])
    if (!isCurrent()) return
    data.value = st
    candidates.value = cd.items || []
    events.value = ev.items || []
    if (st?.jails?.length && !st.jails.some((j: any) => j.name === banJail.value)) {
      banJail.value = st.jails[0].name
    }
  } catch (e) {
    if (!isAbortError(e)) {
      // keep existing state on transient error
    }
  } finally {
    if (isCurrent()) loading.value = false
  }
}

onBeforeUnmount(() => reqGuard.cancel())

watch(
  () => props.refreshTick,
  () => {
    if (!showEdit.value && !showFilterModal.value) {
      load()
    }
  },
  { immediate: true }
)

function fmtDur(sec: number): string {
  if (!sec) return '-'
  if (sec >= 86400) return `${Math.round(sec / 86400)}天`
  if (sec >= 3600) return `${Math.round(sec / 3600)}小时`
  if (sec >= 60) return `${Math.round(sec / 60)}分钟`
  return `${sec}秒`
}

function filteredBanned(j: any): string[] {
  const list: string[] = j.banned_ips || []
  const q = (jailSearch.value[j.name] || '').trim().toLowerCase()
  if (!q) return list
  return list.filter((ip) => ip.toLowerCase().includes(q))
}

function pagedBanned(j: any): string[] {
  const list = filteredBanned(j)
  const p = jailPage.value[j.name] || 1
  return list.slice((p - 1) * BAN_PAGE_SIZE, p * BAN_PAGE_SIZE)
}

function banTotalPages(j: any): number {
  return Math.max(1, Math.ceil(filteredBanned(j).length / BAN_PAGE_SIZE))
}

const filteredCands = computed(() => {
  const q = candSearch.value.trim().toLowerCase()
  if (!q) return candidates.value
  return candidates.value.filter(
    (c) =>
      c.ip.toLowerCase().includes(q) ||
      (c.location || '').toLowerCase().includes(q) ||
      (c.sample_uris || '').toLowerCase().includes(q)
  )
})

const pagedCands = computed(() => {
  const s = (candPage.value - 1) * candPageSize.value
  return filteredCands.value.slice(s, s + candPageSize.value)
})

const filteredEvents = computed(() => {
  let list = events.value
  if (evAction.value) list = list.filter((e) => e.action === evAction.value)
  const q = evSearch.value.trim().toLowerCase()
  if (!q) return list
  return list.filter((e) => e.ip.toLowerCase().includes(q) || e.jail.toLowerCase().includes(q))
})

const pagedEvents = computed(() => {
  const s = (evPage.value - 1) * evPageSize.value
  return filteredEvents.value.slice(s, s + evPageSize.value)
})

async function doBan(ip?: string, jail?: string, mode?: 'temp' | 'perm') {
  const targetIP = (ip || banIP.value).trim()
  const targetJail = jail || banJail.value || 'npm-auth'
  const targetMode = mode || banType.value
  if (!targetIP) return
  err.value = ''
  msg.value = ''
  try {
    await apiFetch('/api/fail2ban/ban', {
      method: 'POST',
      body: JSON.stringify({
        jail: targetJail,
        ip: targetIP,
        ban_type: targetMode,
        duration_sec: targetMode === 'temp' ? 3600 : 0,
      }),
    })
    msg.value = targetMode === 'perm'
      ? `已永久封禁 IP: ${targetIP} (联动 ${targetJail})`
      : `已通过 [${targetJail}] 临时封禁 IP: ${targetIP}`
    if (!ip) banIP.value = ''
    await load()
  } catch (e: any) {
    err.value = e?.message || '封禁失败'
  }
}

async function doUnban(jail: string, ip: string) {
  err.value = ''
  msg.value = ''
  try {
    await apiFetch('/api/fail2ban/unban', {
      method: 'POST',
      body: JSON.stringify({ jail, ip }),
    })
    msg.value = `仅解除 ${jail} 的 ${ip}，其他分组及面板封禁不变`
    await load()
  } catch (e: any) {
    err.value = e?.message || '解封失败'
  }
}

async function viewFilter(jailName: string) {
  filterPreviewTitle.value = jailName
  filterPreviewText.value = '加载中...'
  showFilterModal.value = true
  try {
    const res = await apiFetch(`/api/fail2ban/jails/${encodeURIComponent(jailName)}/filter`)
    filterPreviewText.value = res.config || ''
  } catch (e: any) {
    filterPreviewText.value = e?.message || '读取失败'
  }
}

function openEditJail(j: any) {
  editForm.value = {
    name: j.name,
    description: j.description || '',
    enabled: j.enabled,
    filter: j.filter || j.name,
    logpath: (j.log_paths || []).join('\n'),
    port: j.name === 'sshd' ? '22' : '80,443',
    maxretry: j.maxretry || 5,
    findtime: j.findtime ? `${j.findtime}s` : '10m',
    bantime: j.bantime ? `${j.bantime}s` : '1h',
    ignoreip: j.ignoreip || '127.0.0.1/8 ::1',
    backend: j.name === 'sshd' ? 'systemd' : 'auto',
  }
  showEdit.value = true
}

function openNewJail() {
  editForm.value = {
    name: 'pulse-scan',
    description: '自定义 Web 恶意扫描防护规则',
    enabled: true,
    filter: 'pulse-web',
    logpath: '/var/log/nginx/pulse_access.log',
    port: '80,443',
    maxretry: 10,
    findtime: '10m',
    bantime: '1h',
    ignoreip: '127.0.0.1/8 ::1',
    backend: 'auto',
  }
  showEdit.value = true
}

async function saveJail() {
  err.value = ''
  msg.value = ''
  try {
    await apiFetch('/api/fail2ban/jails', {
      method: 'POST',
      body: JSON.stringify({ ...editForm.value, maxretry: Number(editForm.value.maxretry) }),
    })
    showEdit.value = false
    msg.value = `规则 [${editForm.value.name}] 已保存并热重载 Fail2ban`
    await load()
  } catch (e: any) {
    err.value = e?.message || '保存失败'
  }
}

async function reloadF2B() {
  reloading.value = true
  err.value = ''
  msg.value = ''
  try {
    await apiFetch('/api/fail2ban/reload', { method: 'POST' })
    msg.value = 'Fail2ban 配置已重载'
    await load()
  } catch (e: any) {
    err.value = e?.message || '重载失败'
  } finally {
    reloading.value = false
  }
}
</script>

<template>
  <div class="space-y-4">
    <!-- Header + Sub-Tabs -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="inline-flex rounded-xl p-1 bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-xs">
        <button
          @click="subTab = 'jails'"
          class="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg font-medium transition cursor-pointer"
          :class="subTab === 'jails' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'"
        >
          <ShieldCheck class="w-3.5 h-3.5" /> 防护规则 ({{ data?.jail_count || 0 }})
        </button>
        <button
          @click="subTab = 'candidates'"
          class="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg font-medium transition cursor-pointer"
          :class="subTab === 'candidates' ? 'bg-rose-600 text-white' : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'"
        >
          <Crosshair class="w-3.5 h-3.5" /> 可疑攻击源 ({{ candidates.length }})
        </button>
        <button
          @click="subTab = 'events'"
          class="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg font-medium transition cursor-pointer"
          :class="subTab === 'events' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'"
        >
          <ScrollText class="w-3.5 h-3.5" /> 拦截历史日志 ({{ events.length }})
        </button>
      </div>

      <div class="flex items-center gap-2">
        <button @click="reloadF2B" :disabled="reloading" class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--border-hover)] cursor-pointer">
          <RefreshCw class="w-3.5 h-3.5" :class="{ 'animate-spin': reloading }" /> 重载 Fail2ban
        </button>
        <button @click="openNewJail" class="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs text-white bg-indigo-600 hover:bg-indigo-500 cursor-pointer">
          <Plus class="w-3.5 h-3.5" /> 新增规则
        </button>
      </div>
    </div>

    <div v-if="msg" class="flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs bg-emerald-500/10 border border-emerald-500/25 text-emerald-400">
      <CheckCircle2 class="w-4 h-4" /> {{ msg }}
    </div>
    <div v-if="err" class="flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs bg-rose-500/10 border border-rose-500/25 text-rose-400">
      <AlertCircle class="w-4 h-4" /> {{ err }}
    </div>

    <!-- KPI Strip -->
    <div v-if="data" class="grid grid-cols-2 lg:grid-cols-4 gap-4">
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">引擎状态</div>
        <div class="mt-1.5 flex items-center gap-2 text-sm font-semibold" :class="data.running ? 'text-emerald-400' : 'text-rose-400'">
          <ShieldCheck v-if="data.running" class="w-4 h-4" />
          <ShieldAlert v-else class="w-4 h-4" />
          {{ data.running ? '运行中 (nftables)' : '未运行' }}
        </div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">活跃防护规则</div>
        <div class="mono-num text-xl font-semibold mt-1">{{ data.jail_count }} 条</div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">当前封禁中 IP</div>
        <div class="mono-num text-xl font-semibold mt-1 text-rose-400">{{ formatNum(data.currently_banned) }}</div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">累计封禁 / 触发失败</div>
        <div class="mono-num text-xl font-semibold mt-1">
          {{ formatNum(data.total_banned) }} <span class="text-xs font-normal text-[var(--text-muted)]">/ {{ formatNum(data.total_failed) }}</span>
        </div>
      </div>
    </div>

    <!-- Quick Manual Ban -->
    <div class="bento-card p-3.5 flex flex-wrap items-center gap-2.5 text-xs">
      <span class="font-medium text-[var(--text-secondary)] flex items-center gap-1.5"><Ban class="w-3.5 h-3.5 text-rose-400" /> 手动封禁 IP：</span>
      <input v-model="banIP" placeholder="输入 IP，如 192.0.2.46" class="flex-1 min-w-[180px] mono-num px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
      <select v-model="banJail" class="px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
        <option v-for="j in data?.jails || []" :key="j.name" :value="j.name">规则: {{ j.name }}</option>
      </select>
      <select v-model="banType" class="px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
        <option value="temp">正常封禁 (临时)</option>
        <option value="perm">永久封禁 (永封)</option>
      </select>
      <button
        @click="doBan()"
        class="px-4 py-1.5 rounded-lg text-white font-medium cursor-pointer"
        :class="banType === 'perm' ? 'bg-rose-600 hover:bg-rose-500' : 'bg-amber-600 hover:bg-amber-500'"
      >
        {{ banType === 'perm' ? '立即永封' : '立即封禁' }}
      </button>
    </div>

    <!-- TAB 1: JAILS -->
    <div v-if="subTab === 'jails'" class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div v-for="j in data?.jails || []" :key="j.name" class="bento-card p-5 space-y-3">
        <div class="flex items-start justify-between gap-2">
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <span class="w-2 h-2 rounded-full bg-emerald-500 shrink-0"></span>
              <span class="mono-num text-sm font-semibold">{{ j.name }}</span>
              <span class="px-2 py-0.5 rounded-full text-[10px] bg-indigo-500/15 text-indigo-400">
                {{ fmtDur(j.findtime) }} 内失败 {{ j.maxretry }} 次 → 封禁 {{ fmtDur(j.bantime) }}
              </span>
            </div>
            <!-- Human-readable Chinese explanation -->
            <p class="text-xs text-[var(--text-secondary)] mt-1.5 leading-relaxed">{{ j.description }}</p>
            <div v-if="j.log_paths?.length" class="mono-num text-[11px] text-[var(--text-muted)] mt-1 truncate" :title="j.log_paths.join(', ')">
              数据源: {{ j.log_paths.join(', ') }}
            </div>
            <div v-else class="text-[11px] text-[var(--text-muted)] mt-1">数据源: systemd journald (系统日志)</div>
          </div>
          <div class="flex items-center gap-1 shrink-0">
            <button @click="viewFilter(j.name)" class="p-1.5 rounded-lg hover:bg-[var(--bg-elevated)] text-[var(--text-secondary)] cursor-pointer" title="查看匹配正则与配置">
              <Eye class="w-4 h-4" />
            </button>
            <button @click="openEditJail(j)" class="p-1.5 rounded-lg hover:bg-[var(--bg-elevated)] text-[var(--text-secondary)] cursor-pointer" title="编辑规则参数与注释">
              <Edit3 class="w-4 h-4" />
            </button>
          </div>
        </div>

        <div class="grid grid-cols-3 gap-2 text-xs">
          <div class="p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <div class="text-[11px] text-[var(--text-muted)]">当前封禁</div>
            <div class="mono-num font-semibold text-rose-400 mt-0.5">{{ j.currently_banned }}</div>
          </div>
          <div class="p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <div class="text-[11px] text-[var(--text-muted)]">累计封禁</div>
            <div class="mono-num font-semibold mt-0.5">{{ j.total_banned }}</div>
          </div>
          <div class="p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <div class="text-[11px] text-[var(--text-muted)]">累计触发</div>
            <div class="mono-num font-semibold text-amber-400 mt-0.5">{{ j.total_failed }}</div>
          </div>
        </div>

        <div v-if="j.ignoreip" class="text-[11px] text-[var(--text-muted)] mono-num truncate">
          白名单 (免封): {{ j.ignoreip }}
        </div>

        <!-- Paginated Banned IPs -->
        <div class="pt-2 border-t border-[var(--border-subtle)] space-y-2">
          <div class="flex items-center justify-between gap-2">
            <span class="text-[11px] text-[var(--text-muted)]">当前封禁 IP ({{ filteredBanned(j).length }})：</span>
            <input
              v-if="(j.banned_ips?.length || 0) > 6"
              v-model="jailSearch[j.name]"
              @input="jailPage[j.name] = 1"
              placeholder="搜索封禁 IP..."
              class="w-36 mono-num px-2 py-1 text-[11px] rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"
            />
          </div>
          <div v-if="pagedBanned(j).length" class="flex flex-wrap gap-1.5">
            <span
              v-for="ip in pagedBanned(j)"
              :key="ip"
              class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs mono-num bg-rose-500/15 text-rose-400 border border-rose-500/25"
            >
              <button @click="emit('select-ip', ip)" class="hover:underline cursor-pointer">{{ ip }}</button>
              <button @click="doUnban(j.name, ip)" class="hover:text-white cursor-pointer" title="点击解封">
                <Unlock class="w-3 h-3" />
              </button>
            </span>
          </div>
          <div v-else class="text-xs text-[var(--text-muted)]">当前无封禁中 IP</div>
          <div v-if="banTotalPages(j) > 1" class="flex items-center justify-end gap-2 pt-1 text-[11px] text-[var(--text-muted)] mono-num">
            <span>{{ jailPage[j.name] || 1 }} / {{ banTotalPages(j) }}</span>
            <button :disabled="(jailPage[j.name] || 1) <= 1" @click="jailPage[j.name] = (jailPage[j.name] || 1) - 1" class="px-2 py-0.5 rounded bg-[var(--bg-elevated)] border border-[var(--border-subtle)] disabled:opacity-40 cursor-pointer">上一页</button>
            <button :disabled="(jailPage[j.name] || 1) >= banTotalPages(j)" @click="jailPage[j.name] = (jailPage[j.name] || 1) + 1" class="px-2 py-0.5 rounded bg-[var(--bg-elevated)] border border-[var(--border-subtle)] disabled:opacity-40 cursor-pointer">下一页</button>
          </div>
        </div>
      </div>
    </div>

    <!-- TAB 2: SUSPICIOUS ATTACKERS FEED (DIRECT BAN FROM DATA) -->
    <div v-else-if="subTab === 'candidates'" class="bento-card overflow-hidden">
      <div class="p-4 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 class="text-sm font-semibold">近 7 天可疑攻击源与异常访问 IP</h3>
          <p class="text-xs text-[var(--text-muted)]">直接汇总触发 403/404/499/5xx 的来源 IP 与扫描路径，一键封禁进 Fail2ban</p>
        </div>
        <div class="relative text-xs">
          <Search class="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input v-model="candSearch" placeholder="搜索 IP / 地区 / 扫描路径" class="pl-8 pr-3 py-1.5 w-56 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
        </div>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
            <tr>
              <th class="py-3 px-4 font-medium">来源 IP / 归属地</th>
              <th class="py-3 px-4 font-medium">触发异常路径样例</th>
              <th class="py-3 px-4 font-medium text-right">异常 / 总请求</th>
              <th class="py-3 px-4 font-medium text-right">操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <tr v-for="c in pagedCands" :key="c.ip" class="hover:bg-[var(--bg-elevated)]/40">
              <td class="py-3 px-4 whitespace-nowrap">
                <button @click="emit('select-ip', c.ip)" class="mono-num font-semibold text-indigo-400 hover:underline cursor-pointer">{{ c.ip }}</button>
                <div class="text-[11px] text-[var(--text-muted)] mt-0.5 flex items-center gap-1.5">
                  <span>{{ c.location }}</span>
                  <span class="px-1.5 py-0.2 rounded border text-[10px]" :class="ispBadgeClass(c.isp)">{{ c.isp }}</span>
                </div>
              </td>
              <td class="py-3 px-4 mono-num text-[11px] text-[var(--text-secondary)] max-w-md truncate" :title="c.sample_uris">
                {{ c.sample_uris || '-' }}
              </td>
              <td class="py-3 px-4 text-right mono-num whitespace-nowrap">
                <span class="text-rose-400 font-semibold">{{ c.suspicious }}</span>
                <span class="text-[var(--text-muted)]"> / {{ formatNum(c.pv) }}</span>
              </td>
              <td class="py-3 px-4 text-right whitespace-nowrap">
                <button
                  v-if="c.banned_in"
                  @click="doUnban(c.banned_in, c.ip)"
                  class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] bg-emerald-500/15 text-emerald-400 border border-emerald-500/25 cursor-pointer"
                >
                  <Unlock class="w-3 h-3" /> 已封禁 ({{ c.banned_in }}) · 解封
                </button>
                <div v-else class="inline-flex items-center gap-1.5">
                  <button
                    @click="doBan(c.ip, 'npm-auth', 'temp')"
                    class="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] bg-amber-500/15 text-amber-400 border border-amber-500/25 hover:bg-amber-500/25 cursor-pointer"
                  >
                    <Ban class="w-3 h-3" /> 封禁
                  </button>
                  <button
                    @click="doBan(c.ip, 'npm-auth', 'perm')"
                    class="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] bg-rose-500/15 text-rose-400 border border-rose-500/25 hover:bg-rose-500/25 cursor-pointer"
                  >
                    永封
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="!pagedCands.length">
              <td colspan="4" class="py-10 text-center text-[var(--text-muted)]">暂无可疑异常 IP</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="filteredCands.length" v-model:page="candPage" v-model:page-size="candPageSize" />
    </div>

    <!-- TAB 3: FAIL2BAN ACTION EVENTS LOG -->
    <div v-else class="bento-card overflow-hidden">
      <div class="p-4 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 class="text-sm font-semibold">Fail2ban 实时拦截与解封日志 (/var/log/fail2ban.log)</h3>
          <p class="text-xs text-[var(--text-muted)]">展示最近的 Ban（封禁）、Unban（解封）与 Found（命中触发）记录</p>
        </div>
        <div class="flex items-center gap-2 text-xs">
          <select v-model="evAction" class="px-2.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
            <option value="">全部动作</option>
            <option value="Ban">仅 Ban (封禁)</option>
            <option value="Found">仅 Found (命中)</option>
            <option value="Unban">仅 Unban (解封)</option>
          </select>
          <div class="relative">
            <Search class="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input v-model="evSearch" placeholder="搜 IP 或规则名" class="pl-8 pr-3 py-1.5 w-44 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
        </div>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
            <tr>
              <th class="py-2.5 px-4 font-medium">时间</th>
              <th class="py-2.5 px-4 font-medium">规则 (Jail)</th>
              <th class="py-2.5 px-4 font-medium">动作</th>
              <th class="py-2.5 px-4 font-medium">来源 IP</th>
              <th class="py-2.5 px-4 font-medium text-right">快捷操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <tr v-for="(ev, idx) in pagedEvents" :key="idx" class="hover:bg-[var(--bg-elevated)]/40">
              <td class="py-2.5 px-4 mono-num text-[var(--text-muted)] whitespace-nowrap">{{ ev.time }}</td>
              <td class="py-2.5 px-4 mono-num font-medium">{{ ev.jail }}</td>
              <td class="py-2.5 px-4">
                <span
                  class="px-2 py-0.5 rounded-full text-[11px] font-medium"
                  :class="
                    ev.action === 'Ban' || ev.action === 'Restore'
                      ? 'bg-rose-500/15 text-rose-400'
                      : ev.action === 'Unban'
                        ? 'bg-emerald-500/15 text-emerald-400'
                        : 'bg-amber-500/15 text-amber-400'
                  "
                >
                  {{ ev.action === 'Ban' ? '已封禁' : ev.action === 'Unban' ? '已解封' : ev.action === 'Restore' ? '恢复封禁' : '命中触发' }}
                </span>
              </td>
              <td class="py-2.5 px-4">
                <button @click="emit('select-ip', ev.ip)" class="mono-num text-indigo-400 hover:underline cursor-pointer">{{ ev.ip }}</button>
              </td>
              <td class="py-2.5 px-4 text-right">
                <button
                  v-if="ev.action === 'Ban' || ev.action === 'Restore'"
                  @click="doUnban(ev.jail, ev.ip)"
                  class="text-emerald-400 hover:underline cursor-pointer"
                >
                  解封
                </button>
                <button
                  v-else
                  @click="doBan(ev.ip, ev.jail)"
                  class="text-rose-400 hover:underline cursor-pointer"
                >
                  封禁
                </button>
              </td>
            </tr>
            <tr v-if="!pagedEvents.length">
              <td colspan="5" class="py-10 text-center text-[var(--text-muted)]">暂无拦截日志记录</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="filteredEvents.length" v-model:page="evPage" v-model:page-size="evPageSize" :sizes="[15, 30, 60]" />
    </div>

    <!-- MODALS -->
    <Teleport to="body">
      <!-- Filter Preview Modal -->
      <div v-if="showFilterModal" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showFilterModal = false"></div>
        <div class="relative z-10 w-full max-w-2xl bento-card p-6 space-y-3">
          <div class="flex items-center justify-between">
            <h3 class="text-sm font-semibold">规则配置与匹配正则 [{{ filterPreviewTitle }}]</h3>
            <button @click="showFilterModal = false" class="px-3 py-1 rounded-lg text-xs bg-[var(--bg-elevated)] cursor-pointer">关闭</button>
          </div>
          <pre class="mono-num text-xs p-4 rounded-xl bg-black/85 text-emerald-300 max-h-[65vh] overflow-auto leading-relaxed">{{ filterPreviewText }}</pre>
        </div>
      </div>

      <!-- Edit Jail Modal -->
      <div v-if="showEdit" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showEdit = false"></div>
        <div class="relative z-10 w-full max-w-md bento-card p-6 space-y-3 text-xs">
          <h3 class="text-sm font-semibold">配置 Fail2ban 规则 [{{ editForm.name }}]</h3>
          <div class="grid grid-cols-2 gap-2">
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">规则名 (Jail)</label>
              <input v-model="editForm.name" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">过滤器 (Filter)</label>
              <input v-model="editForm.filter" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">规则用途注释（便于自己理解）</label>
            <input v-model="editForm.description" placeholder="说明这条规则防护什么服务、拦截什么行为" class="w-full px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div class="grid grid-cols-3 gap-2">
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">最大失败次数</label>
              <input v-model="editForm.maxretry" type="number" min="1" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">检测窗口</label>
              <input v-model="editForm.findtime" placeholder="10m" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">封禁时长</label>
              <input v-model="editForm.bantime" placeholder="1h" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">监听日志路径（多路径每行一个，systemd 类留空）</label>
            <textarea v-model="editForm.logpath" rows="2" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"></textarea>
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">白名单 IP (ignoreip)</label>
            <input v-model="editForm.ignoreip" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <label class="inline-flex items-center gap-2 cursor-pointer">
            <input v-model="editForm.enabled" type="checkbox" class="accent-indigo-500" /> 启用该防护规则
          </label>
          <div class="flex justify-end gap-2 pt-2">
            <button @click="showEdit = false" class="px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] cursor-pointer">取消</button>
            <button @click="saveJail" class="px-4 py-2 rounded-lg bg-indigo-600 text-white cursor-pointer">保存并重载</button>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>
