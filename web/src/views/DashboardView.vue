<script setup lang="ts">
import { computed, ref } from 'vue'
import { Server, ShieldCheck, ShieldBan, KeyRound, TrendingUp, TrendingDown, AlertTriangle, ArrowUpRight, ChevronRight, Activity, Users, ArrowUpFromLine, Timer } from 'lucide-vue-next'
import EChart from '../components/EChart.vue'
import Sparkline from '../components/Sparkline.vue'
import RefreshNotice from '../components/RefreshNotice.vue'
import { apiFetch, formatBytes, formatBandwidth, formatNum, formatTime, formatFullTime, statusBadgeClass } from '../lib/api'
import { useSnapshot } from '../lib/useSnapshot'
import { chartColors, echarts } from '../lib/echarts'

const props = defineProps<{
  range: string
  host: string
  isDark: boolean
  refreshTick: number
}>()

const emit = defineEmits<{
  (e: 'navigate', page: 'domains'|'certs'|'whitelist'|'bans'|'logs'|'geoip'|'traffic'|'latency'|'status'): void
  (e: 'inspect-status', status: string): void
  (e: 'select-ip', ip: string): void
  (e: 'select-host', host: string): void
}>()

const actions: Record<string,string> = {auto_temp:'自动临封',auto_perm:'自动永封',ban_temp:'临时封禁',ban_perm:'永久封禁',unban:'手动解除',expire:'到期解除',prune:'批量清理'}
type Point = { ts: number; pv: number; uv: number; bandwidth_kb: number; avg_ms: number }
type Overview = {
  kpi: Record<string, number>
  system: { enabled: number; total: number; due: number; banned: number; today: number; ip: string; trusted: boolean }
  series: Point[]
  security_events: { ip: string; action: string; ts: number }[]
  alerts: { ts: number; real_ip: string; host: string; uri: string; status: number; location: string; request_ms: number }[]
  whitelist_count: number
  top_domains: { host: string; alias: string; pv: number; bytes_sent: number; avg_ms: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number }[]
}

const { data, pending, failed, updated, reload } = useSnapshot<Overview>(
  () => '/api/overview?' + new URLSearchParams({ range: props.range, host: props.host }),
  () => props.refreshTick,
  res => !!res?.kpi && Array.isArray(res.series)
)

const whitelistError = ref('')
async function addWhitelistIP(ip: string) {
  whitelistError.value = ''
  try {
    await apiFetch('/api/whitelist/add', { method: 'POST', body: JSON.stringify({ ip }) })
    await reload()
  } catch {
    whitelistError.value = '添加白名单失败，请重试'
  }
}

const cards = computed(() => {
  const s = data.value?.system
  return s ? [
    { page:'domains', icon:Server, label:'启用代理', value:s.enabled+' / '+s.total, detail:'全部站点', warn:false },
    { page:'certs', icon:KeyRound, label:'证书提醒', value:s.due, detail:'已过期或 14 天内到期', warn:s.due>0 },
    { page:'bans', icon:ShieldBan, label:'面板封禁', value:s.banned, detail:'今日新增 '+s.today+' 次', warn:false },
    { page:'whitelist', icon:ShieldCheck, label:'访问 IP', value:s.ip, detail:s.trusted?'已匹配白名单':'未匹配白名单', warn:!s.trusted }
  ] as const : []
})

const metrics = computed(() => {
  if (!data.value) return []
  const { kpi: k, series } = data.value
  const recent = series.slice(-20)
  return [
    { page:'logs', icon:Activity, label:'总请求数 (PV)', value:formatNum(k.pv), delta:k.pv_delta,
      color:'#818cf8', points:recent.map(p => p.pv) },
    { page:'geoip', icon:Users, label:'独立 IP (UV)', value:formatNum(k.uv), delta:k.uv_delta,
      color:'#10b981', points:recent.map(p => p.uv) },
    { page:'traffic', icon:ArrowUpFromLine, label:'出站流量', value:formatBytes(k.bytes_sent), detail:'入站 ' + formatBytes(k.request_length),
      color:'#3b82f6', points:recent.map(p => p.bandwidth_kb) },
    { page:'latency', icon:Timer, label:'短连接平均耗时', value:k.avg_ms + ' ms', detail:'P95 ' + k.p95_ms + ' ms',
      color:'#a78bfa', points:recent.map(p => p.avg_ms) },
  ] as const
})

const statuses = computed(() => {
  const k = data.value?.kpi
  if (!k) return []
  return [
    { code:'2xx', label:'成功', count:k.s2xx, color:'#10b981' },
    { code:'3xx', label:'重定向', count:k.s3xx, color:'#3b82f6' },
    { code:'4xx', label:'客户端错误', count:k.s4xx, color:'#f59e0b' },
    { code:'5xx', label:'服务端错误', count:k.s5xx, color:'#f43f5e' },
  ].map(s => ({ ...s, percent:k.pv ? s.count * 100 / k.pv : 0 }))
})

function formatPercent(n: number) {
  return n > 0 && n < 0.1 ? '<0.1%' : n.toFixed(1) + '%'
}

function trendOption(bandwidth: boolean) {
  const c = chartColors(props.isDark)
  const points = data.value?.series || []
  const tooltip = {
    trigger: 'axis', confine: true, backgroundColor: c.tooltipBg,
    borderColor: c.tooltipBorder, textStyle: { color: c.tooltipText, fontSize: 12 },
  }
  function line(key: 'pv'|'uv'|'bandwidth_kb', name: string, color: string) {
    return {
      name, type: 'line', smooth: false, showSymbol: points.length === 1, symbolSize: 6,
      data: points.map(p => [p.ts * 1000, p[key]]), yAxisIndex: key === 'uv' ? 1 : 0,
      itemStyle: { color }, lineStyle: { width: 1.8 },
      areaStyle: key === 'uv' ? undefined : {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: color + '52' }, { offset: 1, color: color + '03' },
        ]),
      },
    }
  }
  const axis = {
    type: 'value', splitNumber: 4, minInterval: bandwidth ? undefined : 1,
    axisLabel: { color: c.text, fontSize: 11, hideOverlap: true },
    nameTextStyle: { color: c.text, fontSize: 11 },
    splitLine: { lineStyle: { color: c.splitLine, type: 'dashed' } },
  }
  return {
    animation: !window.matchMedia('(prefers-reduced-motion: reduce)').matches,
    tooltip,
    legend: bandwidth ? undefined : {
      top: 0, left: 'center', icon: 'circle', itemWidth: 8, itemHeight: 8, itemGap: 18,
      textStyle: { color: c.text, fontSize: 12 },
    },
    grid: { left: 7, right: 10, top: bandwidth ? 12 : 38, bottom: 4, containLabel: true },
    xAxis: {
      type: 'time', boundaryGap: false, splitNumber: 6,
      axisPointer: { label: { formatter: (p: { value:number }) => formatFullTime(p.value / 1000).slice(0, -3) } },
      axisLine: { lineStyle: { color: c.axisLine } }, axisTick: { show: false },
      axisLabel: { color: c.text, fontSize: 11, margin: 12, hideOverlap: true, showMaxLabel: false,
        formatter: (ms: number) => formatTime(ms / 1000, props.range) },
    },
    yAxis: bandwidth ? [axis] : [
      { ...axis, name: 'PV' },
      { ...axis, name: 'UV', splitLine: { show: false } },
    ],
    series: bandwidth
      ? [line('bandwidth_kb', '出站带宽 (KB/s)', '#3b82f6')]
      : [line('pv', '请求量', props.isDark ? '#818cf8' : '#4f46e5'), line('uv', '独立 IP', '#10b981')],
  }
}

const pvUvOption = computed(() => trendOption(false))
const bwOption = computed(() => trendOption(true))
</script>

<template>
  <div class="space-y-3 sm:space-y-4">
    <RefreshNotice v-if="failed" :updated="updated" :pending="pending" @retry="reload" />
    <div v-if="pending && !data" role="status" aria-label="加载仪表盘" class="grid grid-cols-2 xl:grid-cols-4 gap-3">
      <div v-for="i in 4" :key="i" class="h-28 bento-card skeleton"></div>
      <div class="col-span-full h-64 bento-card skeleton"></div>
    </div>

    <template v-if="data">
      <div class="grid grid-cols-2 xl:grid-cols-4 gap-2.5 sm:gap-4">
        <button v-for="m in metrics" :key="m.page" @click="emit('navigate', m.page)"
          class="bento-card min-w-0 text-left p-3 sm:p-4 group hover:shadow-sm">
          <div class="flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)]">
            <component :is="m.icon" :style="{ color:m.color }" class="size-4 shrink-0" />
            {{ m.label }}
            <ArrowUpRight class="hidden sm:block size-3.5 ml-auto text-[var(--text-muted)] group-hover:text-indigo-500" />
          </div>
          <div class="flex items-end gap-2 mt-2">
            <div class="mono-num text-[clamp(1rem,4.7vw,1.5rem)] sm:text-2xl font-semibold tracking-tight [overflow-wrap:anywhere]">{{ m.value }}</div>
            <Sparkline v-if="m.points.length > 1" :values="m.points" :color="m.color" class="hidden sm:block ml-auto min-w-0 max-w-[34%] mb-1" aria-hidden="true" />
          </div>
          <div v-if="'delta' in m" class="mt-1.5 flex items-center gap-1 text-[11px] sm:text-xs text-[var(--text-muted)]">
            环比
            <span class="mono-num inline-flex items-center gap-1" :class="m.delta > 0 ? 'text-emerald-700 dark:text-emerald-400' : m.delta < 0 ? 'text-rose-600 dark:text-rose-400' : ''">
              <TrendingUp v-if="m.delta > 0" class="size-3.5" /><TrendingDown v-if="m.delta < 0" class="size-3.5" />
              {{ m.delta > 0 ? '+' : '' }}{{ m.delta }}%
            </span>
          </div>
          <div v-else class="mono-num mt-1.5 text-[11px] sm:text-xs text-[var(--text-muted)]">{{ m.detail }}</div>
        </button>
      </div>

      <div v-if="cards.length" class="bento-card grid grid-cols-2 md:grid-cols-4 gap-px overflow-hidden" style="background:var(--border-subtle)">
        <button v-for="card in cards" :key="card.page" @click="emit('navigate',card.page)" :title="card.label + ' · ' + card.detail"
          class="px-3 py-2.5 sm:px-4 bg-[var(--bg-surface)] flex items-center gap-2.5 text-left hover:bg-[var(--bg-elevated)] transition min-w-0">
          <component :is="card.icon" class="hidden sm:block size-4 shrink-0" :class="card.warn?'text-amber-500':'text-indigo-500'"/>
          <div class="min-w-0 flex-1">
            <div class="flex items-center gap-1.5 text-xs text-[var(--text-secondary)]">
              {{ card.label }}
              <span v-if="card.page === 'whitelist'" class="text-[10px]" :class="card.warn ? 'text-amber-700 dark:text-amber-400' : 'text-emerald-700 dark:text-emerald-400'">{{ card.warn ? '未匹配' : '白名单' }}</span>
              <span v-else class="mono-num font-semibold text-sm" :class="card.warn ? 'text-amber-600 dark:text-amber-400' : 'text-[var(--text-primary)]'">{{ card.value }}</span>
              <ArrowUpRight class="hidden sm:block size-3 ml-auto shrink-0"/>
            </div>
            <div class="mt-0.5 text-[11px] [overflow-wrap:anywhere]" :class="[card.warn ? 'text-amber-700 dark:text-amber-400' : 'text-[var(--text-muted)]', { 'mono-num':card.page === 'whitelist' }]">
              {{ card.page === 'whitelist' ? card.value : card.detail }}
            </div>
          </div>
        </button>
      </div>

      <div class="grid grid-cols-1 xl:grid-cols-3 gap-3 sm:gap-4">
        <div class="bento-card p-3 sm:p-4 xl:col-span-2 min-w-0">
          <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 class="text-sm font-semibold">请求量与独立 IP 趋势</h3>
            <div class="text-xs text-[var(--text-muted)]">{{ data.kpi.active_domains }} 个活跃域名 · 近 {{ range }}</div>
          </div>
          <EChart v-if="data.series.length" :option="pvUvOption" height="210px" />
          <div v-else class="h-[210px] grid place-items-center text-xs text-[var(--text-muted)]">所选范围内暂无请求</div>
        </div>

        <div class="bento-card p-3 sm:p-4 min-w-0 flex flex-col">
          <div class="flex items-center justify-between gap-2 mb-3">
            <h3 class="text-sm font-semibold">状态码分布</h3>
            <button @click="emit('navigate','status')" class="text-xs text-indigo-600 dark:text-indigo-300 hover:underline">异常分析 ↗</button>
          </div>
          <div class="flex items-center justify-between gap-2 text-xs text-[var(--text-muted)]">
            <span>5xx 错误率 <strong class="mono-num text-sm" :class="data.kpi.error_rate >= 5 ? 'text-rose-600 dark:text-rose-400' : 'text-[var(--text-primary)]'">{{ data.kpi.error_rate }}%</strong></span>
            <span v-if="data.kpi.stream_pv">长连接 {{ formatNum(data.kpi.stream_pv) }} 次</span>
          </div>
          <div class="flex rounded-full my-3 h-2 overflow-hidden bg-[var(--bg-elevated)]" aria-hidden="true">
            <span v-for="s in statuses" :key="s.code" :style="{ width: s.percent + '%', background: s.color }"></span>
          </div>
          <button v-for="s in statuses" :key="s.code" @click="emit('inspect-status', s.code)" :title="'查看 ' + s.code + ' 日志'"
            class="flex flex-1 items-center gap-2 rounded-lg px-1 py-2 min-h-9 text-xs hover:bg-[var(--bg-elevated)]">
            <span class="size-2 rounded-full shrink-0" :style="{ background: s.color }"></span>
            <span class="mono-num">{{ s.code }}</span><span class="text-[var(--text-secondary)]">{{ s.label }}</span>
            <span class="mono-num ml-auto font-medium">{{ formatNum(s.count) }}</span>
            <span class="mono-num text-right w-12 text-[var(--text-muted)]">{{ data.kpi.pv ? formatPercent(s.percent) : '—' }}</span>
            <ChevronRight class="size-3.5 shrink-0 text-[var(--text-muted)]" />
          </button>
        </div>
      </div>

      <div class="grid grid-cols-1 xl:grid-cols-3 gap-3 sm:gap-4">
        <div class="bento-card p-3 sm:p-4 xl:col-span-2 min-w-0">
          <div class="flex flex-wrap items-center justify-between gap-2 mb-4">
            <h3 class="text-sm font-semibold">出站带宽 <span class="text-xs text-[var(--text-muted)] font-normal">(KB/s)</span></h3>
            <div class="flex flex-wrap items-center gap-x-3 text-xs text-[var(--text-muted)]">
              <span>当前 <span class="mono-num text-[var(--text-primary)]">{{ formatBandwidth(data.kpi.current_bw_kb) }}</span></span>
              <span>峰值 <span class="mono-num text-blue-600 dark:text-blue-400">{{ formatBandwidth(data.kpi.peak_bw_kb) }}</span></span>
            </div>
          </div>
          <EChart v-if="data.series.length" :option="bwOption" height="210px" />
          <div v-else class="h-[210px] grid place-items-center text-xs text-[var(--text-muted)]">所选范围内暂无带宽数据</div>
        </div>
        <div class="bento-card p-3 sm:p-4 min-w-0 flex flex-col">
          <div class="flex items-center justify-between mb-2"><h3 class="text-sm font-semibold">最近封禁与解封</h3>
            <button @click="emit('navigate','bans')" class="text-xs text-indigo-600 dark:text-indigo-300 hover:underline">全部记录 ↗</button>
          </div>
          <div v-if="!data.security_events?.length" class="text-xs text-[var(--text-muted)] py-6 flex flex-col items-center justify-center gap-2 flex-1">
            <ShieldCheck class="size-6" />暂无封禁事件
          </div>
          <button v-for="(ev,i) in data.security_events" :key="i" @click="ev.ip==='*'?emit('navigate','bans'):emit('select-ip',ev.ip)"
            class="flex items-center w-full text-left text-xs py-2 gap-2 border-b last:border-0 border-[var(--border-subtle)]">
            <span class="size-1.5 rounded-full shrink-0" :class="['expire','unban','prune'].includes(ev.action)?'bg-emerald-500':'bg-amber-500'"/>
            <span class="flex-1 min-w-0"><span class="mono-num block truncate">{{ev.ip==='*'?'批量操作':ev.ip}}</span>
            <span class="text-[11px] text-[var(--text-muted)]">{{formatFullTime(ev.ts)}}</span></span>
            <span class="text-[var(--text-secondary)]">{{actions[ev.action] || ev.action}}</span>
          </button>
        </div>
      </div>

      <!-- Top Domains + Recent Alerts -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div class="bento-card min-w-0 p-3 sm:p-4">
          <div class="flex items-center justify-between mb-3">
            <h3 class="text-sm font-semibold">活跃域名排行</h3>
            <span class="text-xs text-[var(--text-muted)]">{{ host !== 'all' ? '再次点击取消筛选' : '点击域名筛选' }}</span>
          </div>
          <div class="space-y-2.5">
            <button type="button"
              v-for="d in data.top_domains || []"
              :key="d.host"
              @click="emit('select-host', d.host)"
              class="group w-full text-left p-3 rounded-xl border cursor-pointer transition"
              :class="host === d.host
                ? 'bg-indigo-500/10 border-indigo-500/40'
                : 'bg-[var(--bg-elevated)]/60 hover:bg-[var(--bg-elevated)] border-transparent hover:border-[var(--border-hover)]'"
            >
              <div class="flex flex-col sm:flex-row lg:flex-col 2xl:flex-row sm:items-center lg:items-stretch 2xl:items-center justify-between text-xs mb-1.5 gap-2">
                <div class="flex items-center gap-2 min-w-0">
                  <span class="font-medium truncate">{{ d.host }}</span>
                  <span v-if="d.alias" class="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 text-[10px] max-w-[45%] truncate shrink-0">{{ d.alias }}</span>
                  <span v-if="host === d.host" class="px-1.5 py-0.5 rounded bg-indigo-600 text-white text-[10px] shrink-0">已筛选</span>
                </div>
                <div class="mono-num text-[var(--text-secondary)] flex flex-wrap items-center gap-x-2 gap-y-1 shrink-0">
                  <span>{{ formatNum(d.pv) }} 次</span>
                  <span>{{ formatBytes(d.bytes_sent) }}</span>
                  <span>{{ d.avg_ms }}ms</span>
                  <ArrowUpRight class="hidden 2xl:block w-3.5 h-3.5 opacity-0 group-hover:opacity-100 transition" />
                </div>
              </div>
              <div class="h-1.5 rounded-full overflow-hidden flex bg-zinc-800/40">
                <div class="bg-emerald-500" :style="{ width: `${(d.s2xx / Math.max(d.pv, 1)) * 100}%` }"></div>
                <div class="bg-blue-500" :style="{ width: `${(d.s3xx / Math.max(d.pv, 1)) * 100}%` }"></div>
                <div class="bg-amber-500" :style="{ width: `${(d.s4xx / Math.max(d.pv, 1)) * 100}%` }"></div>
                <div class="bg-rose-500" :style="{ width: `${(d.s5xx / Math.max(d.pv, 1)) * 100}%` }"></div>
              </div>
            </button>
            <div v-if="!data.top_domains?.length" class="text-center py-8 text-xs text-[var(--text-muted)]">暂无域名流量数据</div>
          </div>
        </div>

        <div class="bento-card min-w-0 p-3 sm:p-4">
          <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 class="text-sm font-semibold flex items-center gap-1.5">
              <AlertTriangle class="w-4 h-4 text-amber-400" /> 近期异常与短连接慢请求
            </h3>
            <div class="flex items-center gap-2 text-xs text-[var(--text-muted)]">
              <span v-if="data.whitelist_count > 0" class="px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20 text-[11px]">
                白名单 {{ data.whitelist_count }} 条
              </span>
              <button @click="emit('navigate', 'logs')" class="text-indigo-600 dark:text-indigo-300 hover:underline cursor-pointer">
                实时日志 ↗
              </button>
            </div>
          </div>
          <div v-if="whitelistError" role="alert" class="text-xs text-rose-500 mb-2">{{ whitelistError }}</div>
          <div class="space-y-2 max-h-[320px] overflow-y-auto pr-1">
            <div
              v-for="(a, i) in data.alerts || []"
              :key="i"
              class="group p-2.5 rounded-xl bg-[var(--bg-elevated)]/60 border border-[var(--border-subtle)] text-xs relative"
            >
              <div class="min-w-0">
                <div class="flex items-center gap-2 pr-20">
                  <span class="mono-num px-1.5 py-0.5 rounded border text-[11px] font-medium" :class="statusBadgeClass(a.status)">
                    {{ a.status }}
                  </span>
                  <span class="font-medium truncate" :title="a.host + a.uri">{{ a.host }}{{ a.uri }}</span>
                </div>
                <div class="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1.5 text-[11px] text-[var(--text-muted)]">
                  <button @click="emit('select-ip', a.real_ip)" class="mono-num break-all text-indigo-600 dark:text-indigo-300 hover:underline cursor-pointer">
                    {{ a.real_ip }}
                  </button>
                  <span>{{ a.location }}</span>
                  <span class="mono-num">{{ formatFullTime(a.ts) }}</span>
                  <button
                    @click.stop="addWhitelistIP(a.real_ip)"
                    class="transition inline-flex items-center gap-0.5 px-1.5 py-1 rounded bg-[var(--bg-surface)] text-[var(--text-muted)] hover:text-emerald-400 border border-[var(--border-subtle)] text-[10px] cursor-pointer"
                    title="将此 IP 设为白名单（仍记录状态码，不再在报错中显示）"
                  >
                    设为白名单
                  </button>
                </div>
              </div>
              <span class="absolute right-2.5 top-3 mono-num font-medium" :class="a.request_ms >= 800 ? 'text-amber-400' : 'text-[var(--text-secondary)]'">
                {{ a.request_ms }}ms
              </span>
            </div>
            <div v-if="!data.alerts?.length" class="text-center py-8 text-xs text-[var(--text-muted)]">所选范围内暂无异常记录</div>
          </div>
        </div>
      </div>
    </template>
  </div>
</template>
