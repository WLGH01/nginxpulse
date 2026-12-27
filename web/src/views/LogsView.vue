<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { Search, Download, Ban, RotateCcw, Infinity as InfinityIcon, X, ChevronDown, SlidersHorizontal } from 'lucide-vue-next'
import Pagination from '../components/Pagination.vue'
import RefreshNotice from '../components/RefreshNotice.vue'
import { useSnapshot } from '../lib/useSnapshot'
import { apiFetch, formatBytes, formatFullTime, statusBadgeClass } from '../lib/api'

const props = defineProps<{
  range: string
  host: string
  refreshTick: number
  initialQuery?: string
  initialStatus?: string
}>()

const emit = defineEmits<{
  (e: 'select-ip', ip: string): void
  (e: 'clear-initial-query'): void
  (e: 'clear-initial-status'): void
}>()

type LogRow = {
  ts: number; host: string; real_ip: string; location: string; isp: string; method: string
  uri: string; status: number; bytes_sent: number; request_ms: number; upstream_ms: number
  is_stream: number; is_bot: number; user_agent: string; whitelisted: boolean
}

const q = ref(props.initialQuery || '')
const search = ref(q.value.trim())
const statusFilter = ref(props.initialStatus || '')
const methodFilter = ref('')
const kindFilter = ref('')
const excludeStatic = ref(false)
const excludeWhitelist = ref(false)
const showFilters = ref(!!props.initialStatus)
const page = ref(1)
const pageSize = ref(20)
const toast = ref('')
const toastIsErr = ref(false)
const expandedIndex = ref<number | null>(null)
const frozen = shallowRef<LogRow[] | null>(null)
const frozenAt = ref('')
const filterCount = computed(() => [statusFilter.value, methodFilter.value, kindFilter.value, excludeStatic.value, excludeWhitelist.value].filter(Boolean).length)

if (props.initialStatus) emit('clear-initial-status')
let qDebounceTimer: ReturnType<typeof setTimeout> | undefined

function applySearch() {
  clearTimeout(qDebounceTimer)
  search.value = q.value.trim()
}
watch(q, () => {
  clearTimeout(qDebounceTimer)
  if (!q.value.trim()) applySearch()
  else qDebounceTimer = setTimeout(applySearch, 300)
})
watch(() => props.initialQuery, val => {
  if (val) {
    q.value = val
    applySearch()
    emit('clear-initial-query')
  }
}, { immediate: true })
onBeforeUnmount(() => clearTimeout(qDebounceTimer))

const url = computed(() => {
  const params = new URLSearchParams({ range: props.range, host: props.host })
  if (search.value) params.set('q', search.value)
  if (statusFilter.value) params.set('status', statusFilter.value)
  if (methodFilter.value) params.set('method', methodFilter.value)
  if (kindFilter.value) params.set('kind', kindFilter.value)
  if (excludeStatic.value) params.set('exclude_static', '1')
  if (excludeWhitelist.value) params.set('exclude_whitelist', '1')
  return '/api/logs/recent?' + params
})

const { data, pending, failed, updated, reload } = useSnapshot<{ items: LogRow[] }>(
  () => url.value, () => props.refreshTick, res => Array.isArray(res?.items)
)

// Keep the row and its actions stationary while reading details. The latest
// successful response becomes visible as soon as the details are closed.
const items = computed(() => frozen.value ?? data.value?.items ?? [])
function closeDetails() {
  expandedIndex.value = null
  frozen.value = null
}
function toggleExpand(index: number) {
  if (expandedIndex.value === index) return closeDetails()
  if (!frozen.value) frozenAt.value = updated.value
  frozen.value = items.value
  expandedIndex.value = index
}
watch(url, () => {
  page.value = 1
  closeDetails()
})
watch([page, pageSize], closeDetails)

const paged = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return items.value.slice(start, start + pageSize.value)
})

function resetFilters() {
  q.value = ''
  applySearch()
  statusFilter.value = ''
  methodFilter.value = ''
  kindFilter.value = ''
  excludeStatic.value = false
  excludeWhitelist.value = false
  page.value = 1
  closeDetails()
}

async function quickBan(ip: string, banType: 'temp' | 'perm' = 'temp') {
  if (banType === 'perm' && !window.confirm('确定永久封禁 ' + ip + ' 吗？')) return
  try {
    await apiFetch('/api/bans', {
      method: 'POST',
      body: JSON.stringify({ ip, ban_type: banType, duration_sec: banType === 'temp' ? 3600 : 0, jail: 'npm-auth' }),
    })
    toastIsErr.value = false
    toast.value = banType === 'perm' ? `已永久封禁 ${ip}` : `已临时封禁 ${ip} (1 小时)`
    setTimeout(() => (toast.value = ''), 3000)
  } catch (e: any) {
    toastIsErr.value = true
    toast.value = e?.message || '封禁失败'
    setTimeout(() => (toast.value = ''), 4000)
  }
}

function exportCSV() {
  const header = 'time,host,ip,location,method,uri,status,bytes,request_ms,upstream_ms,is_stream\n'
  const rows = items.value
    .map((r) =>
      [
        formatFullTime(r.ts),
        r.host,
        r.real_ip,
        `"${(r.location || '').replace(/"/g, '')}"`,
        r.method,
        `"${(r.uri || '').replace(/"/g, '')}"`,
        r.status,
        r.bytes_sent,
        r.request_ms,
        r.upstream_ms,
        r.is_stream,
      ].join(',')
    )
    .join('\n')
  const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `nginx-pulse-logs-${Date.now()}.csv`
  a.click()
  URL.revokeObjectURL(url)
}
</script>

<template>
  <div class="space-y-4">
    <div
      v-if="toast" role="status"
      class="px-4 py-2.5 rounded-xl text-xs border flex items-center justify-between gap-2"
      :class="toastIsErr ? 'bg-rose-500/15 border-rose-500/25 text-rose-700 dark:text-rose-300' : 'bg-emerald-500/15 border-emerald-500/25 text-emerald-700 dark:text-emerald-300'"
    >
      <span>{{ toast }}</span>
      <button @click="toast = ''" aria-label="关闭提示" class="p-0.5 rounded hover:bg-black/10 cursor-pointer"><X class="w-3.5 h-3.5" /></button>
    </div>

    <RefreshNotice v-if="failed" :updated="frozen ? frozenAt : updated" :pending="pending" @retry="reload" />
    <div class="bento-card overflow-hidden">
      <div class="p-3 sm:p-4 border-b border-[var(--border-subtle)] space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2">
            <h3 class="text-sm font-semibold">访问日志</h3>
            <span class="mono-num text-xs text-[var(--text-muted)]">{{ data ? '最近 ' + items.length + ' 条' : '—' }}</span>
          </div>
          <div class="flex items-center gap-1.5 text-xs">
            <button @click="resetFilters" class="log-control" title="重置日志筛选">
              <RotateCcw class="size-3.5" /> 重置
            </button>
            <button @click="exportCSV" :disabled="!items.length" class="log-control disabled:opacity-50" title="导出当前列表为 CSV">
              <Download class="size-3.5" /> 导出<span class="hidden sm:inline">CSV</span>
            </button>
          </div>
        </div>
        <div class="flex flex-wrap items-center gap-2 text-xs">
          <div class="relative flex-1 min-w-0 sm:min-w-52">
            <Search class="size-4 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input v-model="q" @keyup.enter="applySearch" aria-label="搜索日志"
              placeholder="搜索 IP、路径、域名或 UA"
              class="w-full pl-8 pr-7 h-9 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            <button v-if="q" @click="q = ''" title="清除关键词"
              class="p-2 absolute right-0 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)]">
              <X class="size-4" />
            </button>
          </div>
          <div class="sm:hidden">
            <button @click="showFilters = !showFilters" class="log-control" :aria-expanded="showFilters">
              <SlidersHorizontal class="size-3.5" />筛选<span v-if="filterCount" class="text-indigo-600 dark:text-indigo-300">{{ filterCount }}</span>
            </button>
          </div>
          <div :class="showFilters ? 'grid' : 'hidden'" class="w-full grid-cols-2 sm:flex sm:w-auto gap-2">
            <select v-model="methodFilter" aria-label="请求方法" class="log-control">
              <option value="">全部方法</option>
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
            </select>
            <select v-model="statusFilter" aria-label="状态码" class="log-control">
              <option value="">全部状态</option>
              <option value="err">仅异常 (4xx+5xx)</option>
              <option value="2xx">2xx 成功</option>
              <option value="3xx">3xx 跳转</option>
              <option value="4xx">4xx 客户端</option>
              <option value="5xx">5xx 服务端</option>
              <option value="401">401 未授权</option>
              <option value="403">403 禁止</option>
              <option value="404">404 未找到</option>
              <option value="502">502 网关错</option>
            </select>
            <select v-model="kindFilter" aria-label="流量类型" class="log-control col-span-2">
              <option value="">全部流量类型</option>
              <option value="short">仅短连接</option>
              <option value="stream">仅长连接/流媒体</option>
              <option value="bot">仅爬虫/脚本</option>
              <option value="slow">仅慢请求 (≥800ms)</option>
            </select>
          </div>
        </div>

        <div :class="showFilters ? 'flex' : 'hidden'" class="sm:flex flex-wrap items-center gap-1.5 text-xs">
          <button @click="excludeStatic = !excludeStatic" :aria-pressed="excludeStatic" class="log-chip">排除静态文件</button>
          <button @click="excludeWhitelist = !excludeWhitelist" :aria-pressed="excludeWhitelist" class="log-chip">排除白名单</button>
          <button @click="statusFilter = statusFilter === 'err' ? '' : 'err'" :aria-pressed="statusFilter === 'err'" class="log-chip">仅看 4xx / 5xx</button>
          <button @click="kindFilter = kindFilter === 'bot' ? '' : 'bot'" :aria-pressed="kindFilter === 'bot'" class="log-chip">爬虫与脚本</button>
          <button @click="kindFilter = kindFilter === 'slow' ? '' : 'slow'" :aria-pressed="kindFilter === 'slow'" class="log-chip">慢请求 ≥ 800 ms</button>
        </div>
        <div v-if="frozen" class="flex flex-wrap gap-1.5 text-xs text-[var(--text-muted)]">
          已固定 {{ frozenAt }} 的列表
          <button @click="closeDetails" class="text-indigo-600 dark:text-indigo-300 hover:underline">收起并显示最新日志</button>
        </div>
      </div>

      <div class="log-table">
        <table class="w-full table-fixed text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/50">
            <tr>
              <th class="w-[102px]">时间</th>
              <th class="w-[76px]">状态</th>
              <th>域名与路径</th>
              <th class="w-[21%]">访客 IP / 归属地</th>
              <th class="w-[88px] text-right">流量</th>
              <th class="w-[102px] text-right">耗时 / 回源</th>
              <th class="w-[86px] text-right">封禁</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <template v-for="(r, idx) in paged" :key="idx">
              <tr @click="toggleExpand(idx)" class="log-row hover:bg-[var(--bg-elevated)]/50 cursor-pointer"
                :class="{ 'bg-[var(--bg-elevated)]/50': expandedIndex === idx }">
                <td class="log-time mono-num">
                  <button class="flex items-center gap-1.5 text-left" @click.stop="toggleExpand(idx)"
                    :aria-expanded="expandedIndex === idx" :aria-label="(expandedIndex === idx ? '收起' : '展开') + '请求详情 ' + r.host">
                    <ChevronDown class="size-3.5 text-[var(--text-muted)] transition-transform" :class="{ 'rotate-180': expandedIndex === idx }" />
                    <span>{{ formatFullTime(r.ts).slice(6) }}<span class="log-date text-[var(--text-muted)]">{{ formatFullTime(r.ts).slice(0,5) }}</span></span>
                  </button>
                </td>
                <td class="log-status">
                  <span class="mono-num px-1.5 py-0.5 rounded border text-[11px] font-medium" :class="statusBadgeClass(r.status)">{{ r.status }}</span>
                  <span v-if="r.is_stream" class="text-violet-700 dark:text-violet-300">长连接</span>
                  <span v-if="r.is_bot" class="text-amber-700 dark:text-amber-400">爬虫</span>
                </td>
                <td class="log-path" :title="r.method + ' ' + r.host + r.uri">
                  <div class="truncate"><span class="mono-num text-indigo-600 dark:text-indigo-300 font-semibold mr-1">{{ r.method }}</span>{{ r.host }}</div>
                  <div class="mono-num text-[var(--text-muted)] truncate">{{ r.uri }}</div>
                </td>
                <td class="log-visitor">
                  <button @click.stop="emit('select-ip', r.real_ip)" :title="r.real_ip"
                    class="block max-w-full truncate mono-num text-indigo-600 dark:text-indigo-300 hover:underline">{{ r.real_ip }}</button>
                  <div class="truncate text-[var(--text-muted)]">
                    <span v-if="r.whitelisted" class="text-emerald-700 dark:text-emerald-400">白名单 · </span>{{ r.location }}
                  </div>
                </td>
                <td class="log-bytes text-right mono-num">{{ formatBytes(r.bytes_sent) }}</td>
                <td class="log-duration text-right mono-num">
                  <span :class="{'text-amber-700 dark:text-amber-400': !r.is_stream && r.request_ms >= 800}">{{ r.request_ms >= 1000 ? (r.request_ms / 1000).toFixed(1) + 's' : r.request_ms + 'ms' }}</span>
                  <span class="log-upstream text-[var(--text-muted)]">{{ r.upstream_ms }}ms</span>
                </td>
                <td class="log-actions text-right" @click.stop>
                  <div class="inline-flex gap-1">
                    <button @click="quickBan(r.real_ip, 'temp')" class="p-1.5 rounded hover:bg-amber-500/15 text-amber-700 dark:text-amber-400" title="临时封禁此 IP (1小时)">
                      <Ban class="size-4" />
                    </button>
                    <button @click="quickBan(r.real_ip, 'perm')" class="p-1.5 rounded hover:bg-rose-500/15 text-rose-600 dark:text-rose-400" title="永久封禁此 IP">
                      <InfinityIcon class="size-4" />
                    </button>
                  </div>
                </td>
              </tr>
              <tr v-if="expandedIndex === idx" class="bg-[var(--bg-elevated)]/50">
                <td colspan="7" class="p-4 space-y-2 [overflow-wrap:anywhere]">
                  <div><span class="text-[var(--text-muted)] mr-2">完整路径</span><span class="mono-num">{{ r.method }} {{ r.host }}{{ r.uri }}</span></div>
                  <div><span class="text-[var(--text-muted)] mr-2">User-Agent</span><span class="mono-num">{{ r.user_agent || '(空)' }}</span></div>
                  <div class="flex flex-wrap gap-x-4 gap-y-1 text-[var(--text-secondary)]">
                    <span>{{ r.real_ip }}</span>
                    <span v-if="r.location || r.isp">{{ r.location }} {{ r.isp }}</span>
                    <span>回源 {{ r.upstream_ms }} ms</span>
                  </div>
                  <div class="mobile-actions gap-2 pt-1">
                    <button @click="quickBan(r.real_ip, 'temp')" class="log-control text-amber-700 dark:text-amber-400"><Ban class="size-3.5" />临时封禁 1 小时</button>
                    <button @click="quickBan(r.real_ip, 'perm')" class="log-control text-rose-600 dark:text-rose-400"><InfinityIcon class="size-3.5" />永久封禁</button>
                  </div>
                </td>
              </tr>
            </template>
            <tr v-if="!paged.length && !failed">
              <td colspan="7" class="py-10 text-center text-[var(--text-muted)]" role="status">
                {{ pending ? '正在查询日志…' : '暂无匹配的实时日志' }}
                <button v-if="!pending && (filterCount || q)" @click="resetFilters" class="ml-2 text-indigo-600 dark:text-indigo-300">重置筛选</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="items.length" v-model:page="page" v-model:page-size="pageSize" :sizes="[20, 50, 100]" />
    </div>
  </div>
</template>

<style scoped>
.log-control, .log-chip {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.3rem;
  min-width: 0;
  min-height: 2.25rem;
  padding: 0 0.6rem;
  border: 1px solid var(--border-subtle);
  border-radius: 0.5rem;
  background-color: var(--bg-elevated);
}
.log-chip {
  min-height: 1.9rem;
  border-radius: 1rem;
  background-color: transparent;
  color: var(--text-secondary);
}
.log-control:hover, .log-chip:hover { border-color: var(--border-hover); }
.log-chip[aria-pressed="true"] { background-color: #4f46e5; color: white; }
.log-table { container-type: inline-size; }
.log-row td, th { padding: 0.625rem; line-height: 1.25rem; overflow-wrap: anywhere; }
th { font-weight: 500; }
.log-date, .log-upstream, .log-status > span + span { display: block; }
.log-date, .log-status > span + span { font-size: 11px; }
.log-status > span + span { margin-top: 2px; }
.mobile-actions { display: none; }

@container (max-width: 839px) {
  table, tbody, tr, td { display: block; }
  thead, .log-actions, .log-upstream { display: none; }
  .log-row {
    display: grid;
    grid-template-columns: 1fr auto;
    grid-template-areas: "time status" "path duration" "visitor bytes";
    gap: 0.25rem 0.625rem;
    align-items: center;
    padding: 0.75rem;
  }
  .log-row td { min-width: 0; padding: 0; }
  .log-time { grid-area: time; color: var(--text-muted); }
  .log-date { display: inline; margin-left: 0.5rem; }
  .log-status { grid-area: status; display: flex; gap: 0.25rem; align-items: center; justify-content: end; }
  .log-path { grid-area: path; }
  .log-duration { grid-area: duration; }
  .log-visitor { grid-area: visitor; display: flex; gap: 0.5rem; }
  .log-visitor button { flex-shrink: 0; }
  .log-bytes { grid-area: bytes; color: var(--text-muted); }
  .mobile-actions { display: flex; flex-wrap: wrap; }
}
</style>
