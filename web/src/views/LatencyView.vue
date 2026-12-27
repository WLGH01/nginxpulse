<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import EChart from '../components/EChart.vue'
import Pagination from '../components/Pagination.vue'
import { apiFetch, createRequestGuard, isAbortError, formatTime, formatFullTime, statusBadgeClass } from '../lib/api'
import { chartColors } from '../lib/echarts'

const props = defineProps<{
  range: string
  host: string
  isDark: boolean
  refreshTick: number
}>()

const emit = defineEmits<{ (e: 'select-ip', ip: string): void }>()
const data = ref<any>(null)
const listTab = ref<'slow' | 'streams'>('slow')
const onlyOverThresh = ref(false)
const page = ref(1)
const pageSize = ref(10)

watch([listTab, onlyOverThresh], () => { page.value = 1 })

const activeRows = computed(() => {
  if (!data.value) return []
  let list = listTab.value === 'slow' ? (data.value.slow || []) : (data.value.streams || [])
  if (listTab.value === 'slow' && onlyOverThresh.value) {
    list = list.filter((r: any) => r.is_over_thresh)
  }
  return list
})

const pagedRows = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return activeRows.value.slice(start, start + pageSize.value)
})

const reqGuard = createRequestGuard()

async function load() {
  const { signal, isCurrent } = reqGuard.next()
  try {
    const q = new URLSearchParams({ range: props.range, host: props.host })
    const res = await apiFetch(`/api/latency?${q}`, { signal })
    if (isCurrent()) data.value = res
  } catch (e) {
    if (!isAbortError(e)) {
      // ignore transient error
    }
  }
}

onBeforeUnmount(() => reqGuard.cancel())

watch(() => [props.range, props.host, props.refreshTick], load, { immediate: true })

const trendOption = computed(() => {
  const c = chartColors(props.isDark)
  const list = data.value?.trend || []
  return {
    tooltip: { trigger: 'axis', backgroundColor: c.tooltipBg, borderColor: c.tooltipBorder, textStyle: { color: c.tooltipText, fontSize: 12 } },
    legend: { top: 0, right: 0, textStyle: { color: c.text, fontSize: 11 } },
    grid: { left: 48, right: 16, top: 32, bottom: 26 },
    xAxis: { type: 'category', data: list.map((i: any) => formatTime(i.ts, props.range)), axisLine: { lineStyle: { color: c.axisLine } }, axisLabel: { color: c.text, fontSize: 11 } },
    yAxis: { type: 'value', splitLine: { lineStyle: { color: c.splitLine } }, axisLabel: { color: c.text, fontSize: 11, formatter: '{value} ms' } },
    series: [
      { name: '总耗时 (request_time)', type: 'line', smooth: 0.35, showSymbol: false, data: list.map((i: any) => i.req_ms), itemStyle: { color: '#f59e0b' }, lineStyle: { width: 2 } },
      { name: '上游耗时 (upstream_time)', type: 'line', smooth: 0.35, showSymbol: false, data: list.map((i: any) => i.up_ms), itemStyle: { color: '#6366f1' }, lineStyle: { width: 2 } },
    ],
  }
})

const histOption = computed(() => {
  const c = chartColors(props.isDark)
  const list = data.value?.histogram || []
  const colors = ['#10b981', '#3b82f6', '#f59e0b', '#f43f5e']
  return {
    tooltip: { trigger: 'axis', backgroundColor: c.tooltipBg, borderColor: c.tooltipBorder, textStyle: { color: c.tooltipText, fontSize: 12 } },
    grid: { left: 44, right: 16, top: 18, bottom: 26 },
    xAxis: { type: 'category', data: list.map((i: any) => i.bucket), axisLine: { lineStyle: { color: c.axisLine } }, axisLabel: { color: c.text, fontSize: 11 } },
    yAxis: { type: 'value', splitLine: { lineStyle: { color: c.splitLine } }, axisLabel: { color: c.text, fontSize: 11 } },
    series: [
      {
        type: 'bar',
        barWidth: 32,
        data: list.map((i: any, idx: number) => ({ value: i.count, itemStyle: { color: colors[idx], borderRadius: [6, 6, 0, 0] } })),
      },
    ],
  }
})
</script>

<template>
  <div class="space-y-4">
    <!-- Percentile KPI Strip -->
    <div class="grid grid-cols-2 lg:grid-cols-6 gap-4">
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">P50 中位耗时</div>
        <div class="mono-num text-xl font-semibold mt-1 text-emerald-400">{{ data?.p50_ms ?? 0 }} ms</div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">P95 耗时</div>
        <div class="mono-num text-xl font-semibold mt-1 text-blue-400">{{ data?.p95_ms ?? 0 }} ms</div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">P99 长尾耗时</div>
        <div class="mono-num text-xl font-semibold mt-1 text-amber-400">{{ data?.p99_ms ?? 0 }} ms</div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">短连接均耗时</div>
        <div class="mono-num text-xl font-semibold mt-1">{{ data?.avg_req_ms ?? 0 }} ms</div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">FRP/后端回源耗时</div>
        <div class="mono-num text-xl font-semibold mt-1 text-indigo-400">{{ data?.avg_up_ms ?? 0 }} ms</div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">WS / 流媒体长连接</div>
        <div class="mono-num text-xl font-semibold mt-1 text-violet-400">{{ data?.stream_count ?? 0 }}</div>
      </div>
    </div>

    <!-- Trend + Histogram -->
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="bento-card p-5 lg:col-span-2">
        <h3 class="text-sm font-semibold mb-1">公网总耗时 vs 后端上游耗时对比</h3>
        <p class="text-xs text-[var(--text-muted)] mb-2">二者差值越大说明公网链路延迟高；高度贴合说明瓶颈在后端服务</p>
        <EChart :option="trendOption" height="250px" />
      </div>
      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-1">耗时区间分布</h3>
        <p class="text-xs text-[var(--text-muted)] mb-2">按响应时间分桶统计</p>
        <EChart :option="histOption" height="250px" />
      </div>
    </div>

    <!-- Slow requests vs FRP Long Connections -->
    <div class="bento-card overflow-hidden">
      <div class="p-4 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 class="text-sm font-semibold">{{ listTab === 'slow' ? '短连接慢请求诊断（已剔除长连接）' : 'FRP 长连接 / WebSocket / 视频流会话' }}</h3>
          <p class="text-xs text-[var(--text-muted)] mt-0.5">
            慢请求判定阈值（可在系统设置修改）：本机服务 ≥ <span class="mono-num">{{ data?.slow_threshold_local_ms ?? 800 }}ms</span> · FRP 跨境穿透 ≥ <span class="mono-num">{{ data?.slow_threshold_frp_ms ?? 2000 }}ms</span>
          </p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <label v-if="listTab === 'slow'" class="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)] cursor-pointer select-none">
            <input v-model="onlyOverThresh" type="checkbox" class="accent-indigo-500" /> 仅看超阈值
          </label>
          <div class="inline-flex rounded-lg p-0.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs">
            <button @click="listTab = 'slow'" class="px-3 py-1 rounded-md cursor-pointer" :class="listTab === 'slow' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)]'">
              短连接 ({{ data?.slow?.length || 0 }})
            </button>
            <button @click="listTab = 'streams'" class="px-3 py-1 rounded-md cursor-pointer" :class="listTab === 'streams' ? 'bg-violet-600 text-white' : 'text-[var(--text-secondary)]'">
              长连接 / 流媒体 ({{ data?.streams?.length || 0 }})
            </button>
          </div>
        </div>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
            <tr>
              <th class="py-3 px-4 font-medium">{{ listTab === 'slow' ? '总耗时 / 回源' : '连接持续时长' }}</th>
              <th class="py-3 px-4 font-medium">状态</th>
              <th class="py-3 px-4 font-medium">域名与归并路径</th>
              <th class="py-3 px-4 font-medium">上游节点</th>
              <th class="py-3 px-4 font-medium">访客 IP 与地区</th>
              <th class="py-3 px-4 font-medium text-right">时间</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <tr v-for="(s, idx) in pagedRows" :key="idx" class="hover:bg-[var(--bg-elevated)]/40">
              <td class="py-3 px-4 mono-num">
                <span v-if="listTab === 'slow'" class="font-semibold" :class="s.is_over_thresh ? 'text-amber-400' : 'text-[var(--text-primary)]'">{{ s.request_ms }}ms</span>
                <span v-else class="font-semibold text-violet-400">{{ s.request_ms >= 1000 ? (s.request_ms / 1000).toFixed(1) + 's' : s.request_ms + 'ms' }}</span>
                <span v-if="listTab === 'slow'" class="text-[var(--text-muted)]"> / {{ s.upstream_ms }}ms</span>
              </td>
              <td class="py-3 px-4">
                <span class="mono-num px-1.5 py-0.5 rounded border text-[11px]" :class="statusBadgeClass(s.status)">{{ s.status }}</span>
              </td>
              <td class="py-3 px-4 max-w-xs truncate" :title="s.host + s.uri">
                <span v-if="s.link_type === 'frp'" class="mr-1 px-1 py-0.5 rounded bg-cyan-500/15 text-cyan-400 text-[10px]">FRP</span>
                <span class="font-medium">{{ s.host }}</span><span class="mono-num text-[var(--text-secondary)]">{{ s.uri }}</span>
              </td>
              <td class="py-3 px-4 mono-num text-[var(--text-muted)]">{{ s.upstream_addr || '-' }}</td>
              <td class="py-3 px-4">
                <button @click="emit('select-ip', s.real_ip)" class="mono-num text-indigo-400 hover:underline cursor-pointer">{{ s.real_ip }}</button>
                <span class="text-[11px] text-[var(--text-muted)] ml-1.5">{{ s.location }}</span>
              </td>
              <td class="py-3 px-4 text-right mono-num text-[var(--text-muted)]">{{ formatFullTime(s.ts) }}</td>
            </tr>
            <tr v-if="!pagedRows.length">
              <td colspan="6" class="py-8 text-center text-[var(--text-muted)]">暂无记录</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="activeRows.length" v-model:page="page" v-model:page-size="pageSize" />
    </div>
  </div>
</template>
