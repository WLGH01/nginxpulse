<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import EChart from '../components/EChart.vue'
import { apiFetch, createRequestGuard, isAbortError, formatBytes, formatNum, formatTime } from '../lib/api'
import { chartColors, echarts } from '../lib/echarts'

const props = defineProps<{
  range: string
  host: string
  isDark: boolean
  refreshTick: number
}>()

const emit = defineEmits<{ (e: 'select-ip', ip: string): void }>()
const data = ref<any>(null)
const expandURI = ref(false)
const ipPage = ref(1)
const IP_PAGE_SIZE = 8

const pagedIPs = computed(() => {
  const list = data.value?.by_ip || []
  const start = (ipPage.value - 1) * IP_PAGE_SIZE
  return list.slice(start, start + IP_PAGE_SIZE)
})
const ipTotalPages = computed(() => Math.max(1, Math.ceil((data.value?.by_ip?.length || 0) / IP_PAGE_SIZE)))

const reqGuard = createRequestGuard()

async function load() {
  const { signal, isCurrent } = reqGuard.next()
  try {
    const q = new URLSearchParams({ range: props.range, host: props.host })
    const res = await apiFetch(`/api/traffic?${q}`, { signal })
    if (isCurrent()) data.value = res
  } catch (e) {
    if (!isAbortError(e)) {
      // ignore transient error
    }
  }
}

onBeforeUnmount(() => reqGuard.cancel())

watch(() => [props.range, props.host, props.refreshTick], load, { immediate: true })

const bwTrendOption = computed(() => {
  const c = chartColors(props.isDark)
  const list = data.value?.trend || []
  return {
    tooltip: { trigger: 'axis', backgroundColor: c.tooltipBg, borderColor: c.tooltipBorder, textStyle: { color: c.tooltipText, fontSize: 12 } },
    legend: { top: 0, right: 0, textStyle: { color: c.text, fontSize: 11 } },
    grid: { left: 6, right: 16, top: 36, bottom: 6, containLabel: true },
    xAxis: { type: 'category', data: list.map((i: any) => formatTime(i.ts, props.range)), axisLine: { lineStyle: { color: c.axisLine } }, axisLabel: { color: c.text, fontSize: 11 } },
    yAxis: { type: 'value', splitLine: { lineStyle: { color: c.splitLine } }, axisLabel: { color: c.text, fontSize: 11, formatter: '{value} KB/s' } },
    series: [
      {
        name: '下行出站 (bytes_sent)',
        type: 'line',
        smooth: 0.35,
        showSymbol: false,
        data: list.map((i: any) => i.out_kbps),
        itemStyle: { color: '#3b82f6' },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: 'rgba(59,130,246,0.28)' },
            { offset: 1, color: 'rgba(59,130,246,0.01)' },
          ]),
        },
      },
      {
        name: '上行入站 (request_length)',
        type: 'line',
        smooth: 0.35,
        showSymbol: false,
        data: list.map((i: any) => i.in_kbps),
        itemStyle: { color: '#10b981' },
      },
    ],
  }
})
</script>

<template>
  <div class="space-y-4">
    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
      <div class="bento-card p-5">
        <div class="text-xs text-[var(--text-muted)]">总下行响应流量 (bytes_sent)</div>
        <div class="mono-num text-2xl font-semibold mt-1 text-blue-400">{{ formatBytes(data?.total_out || 0) }}</div>
      </div>
      <div class="bento-card p-5">
        <div class="text-xs text-[var(--text-muted)]">总上行请求流量 (request_length)</div>
        <div class="mono-num text-2xl font-semibold mt-1 text-emerald-400">{{ formatBytes(data?.total_in || 0) }}</div>
      </div>
    </div>

    <div class="bento-card p-5">
      <h3 class="text-sm font-semibold mb-1">上下行带宽时间趋势</h3>
      <p class="text-xs text-[var(--text-muted)] mb-2">实时区分下行出站与上行请求速率</p>
      <EChart :option="bwTrendOption" height="260px" />
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <!-- By Domain -->
      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-3">按域名流量排行</h3>
        <div class="space-y-2 text-xs">
          <div v-for="d in data?.by_domain || []" :key="d.host" class="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <span class="font-medium truncate">{{ d.host }}</span>
            <span class="mono-num text-blue-400 shrink-0">{{ formatBytes(d.bytes_sent) }}</span>
          </div>
        </div>
      </div>

      <!-- By URI (Normalized + Compact Top 6 with Category Tag & Percentage Bar) -->
      <div class="bento-card p-5">
        <div class="flex items-center justify-between mb-3">
          <div>
            <h3 class="text-sm font-semibold">高耗流业务路径</h3>
            <p class="text-[11px] text-[var(--text-muted)]">动态 ID 已归并，定位最吃 VPS 带宽的资源</p>
          </div>
          <button
            v-if="(data?.by_uri?.length || 0) > 6"
            @click="expandURI = !expandURI"
            class="text-[11px] text-indigo-400 hover:underline cursor-pointer"
          >
            {{ expandURI ? '收起' : `展开全部 (${data.by_uri.length})` }}
          </button>
        </div>
        <div class="space-y-2.5 text-xs">
          <div
            v-for="(u, i) in (expandURI ? data?.by_uri : (data?.by_uri || []).slice(0, 6))"
            :key="i"
            class="p-2.5 rounded-lg bg-[var(--bg-elevated)]/60 space-y-1.5"
          >
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-1.5 min-w-0">
                <span class="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-400 text-[10px] shrink-0">{{ u.category || '资源' }}</span>
                <span class="mono-num truncate font-medium" :title="u.host + u.uri">{{ u.uri }}</span>
              </div>
              <span class="mono-num text-blue-400 shrink-0">{{ formatBytes(u.bytes_sent) }}</span>
            </div>
            <div class="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
              <span class="truncate">{{ u.host }} · {{ formatNum(u.pv) }} 次</span>
              <span class="mono-num">{{ u.pct }}%</span>
            </div>
            <div class="h-1 rounded-full bg-zinc-800/50 overflow-hidden">
              <div class="h-full bg-blue-500/80 rounded-full" :style="{ width: `${Math.min(u.pct || 0, 100)}%` }"></div>
            </div>
          </div>
          <div v-if="!data?.by_uri?.length" class="text-center py-6 text-[var(--text-muted)]">暂无数据</div>
        </div>
      </div>

      <!-- By IP (Paginated) -->
      <div class="bento-card p-5 flex flex-col justify-between">
        <div>
          <div class="flex items-center justify-between mb-3">
            <h3 class="text-sm font-semibold">访客 IP 流量排行</h3>
            <span v-if="ipTotalPages > 1" class="mono-num text-[11px] text-[var(--text-muted)]">{{ ipPage }} / {{ ipTotalPages }}</span>
          </div>
          <div class="space-y-2 text-xs">
            <div v-for="ip in pagedIPs" :key="ip.ip" class="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
              <div class="min-w-0">
                <button @click="emit('select-ip', ip.ip)" class="mono-num text-indigo-400 hover:underline cursor-pointer">{{ ip.ip }}</button>
                <div class="text-[11px] text-[var(--text-muted)] truncate">{{ ip.location }} · {{ ip.isp }}</div>
              </div>
              <span class="mono-num text-blue-400 shrink-0">{{ formatBytes(ip.bytes_sent) }}</span>
            </div>
          </div>
        </div>
        <div v-if="ipTotalPages > 1" class="flex justify-end gap-2 mt-3 pt-2 border-t border-[var(--border-subtle)] text-[11px]">
          <button :disabled="ipPage <= 1" @click="ipPage--" class="px-2 py-1 rounded bg-[var(--bg-elevated)] disabled:opacity-40 cursor-pointer">上一页</button>
          <button :disabled="ipPage >= ipTotalPages" @click="ipPage++" class="px-2 py-1 rounded bg-[var(--bg-elevated)] disabled:opacity-40 cursor-pointer">下一页</button>
        </div>
      </div>
    </div>
  </div>
</template>
