<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { Search } from 'lucide-vue-next'
import EChart from '../components/EChart.vue'
import Pagination from '../components/Pagination.vue'
import { apiFetch, createRequestGuard, isAbortError, formatNum, formatTime, formatFullTime, statusBadgeClass } from '../lib/api'
import { chartColors } from '../lib/echarts'

const props = defineProps<{
  range: string
  host: string
  isDark: boolean
  refreshTick: number
}>()

const emit = defineEmits<{ (e: 'select-ip', ip: string): void }>()
const data = ref<any>(null)
const errSearch = ref('')
const codeFilter = ref<number>(0)
const includeWhitelist = ref(false)
const errPage = ref(1)
const errPageSize = ref(10)

watch([errSearch, codeFilter, includeWhitelist], () => { errPage.value = 1 })

const filteredErrors = computed(() => {
  let list = data.value?.errors || []
  if (codeFilter.value > 0) {
    list = list.filter((e: any) => e.status === codeFilter.value)
  }
  const q = errSearch.value.trim().toLowerCase()
  if (!q) return list
  return list.filter(
    (e: any) =>
      e.host.toLowerCase().includes(q) ||
      e.uri.toLowerCase().includes(q) ||
      e.real_ip.toLowerCase().includes(q)
  )
})

const pagedErrors = computed(() => {
  const start = (errPage.value - 1) * errPageSize.value
  return filteredErrors.value.slice(start, start + errPageSize.value)
})

const reqGuard = createRequestGuard()

async function load() {
  const { signal, isCurrent } = reqGuard.next()
  try {
    const q = new URLSearchParams({ range: props.range, host: props.host })
    if (includeWhitelist.value) q.set('include_whitelist', '1')
    const res = await apiFetch(`/api/status?${q}`, { signal })
    if (isCurrent()) data.value = res
  } catch (e) {
    if (!isAbortError(e)) {
      // ignore transient error
    }
  }
}

onBeforeUnmount(() => reqGuard.cancel())

async function addWhitelistIP(ip: string) {
  await apiFetch('/api/whitelist/add', { method: 'POST', body: JSON.stringify({ ip }) })
  await load()
}

watch(() => [props.range, props.host, props.refreshTick, includeWhitelist.value], load, { immediate: true })

const donutOption = computed(() => {
  const c = chartColors(props.isDark)
  const s = data.value?.summary || {}
  return {
    tooltip: { trigger: 'item', backgroundColor: c.tooltipBg, borderColor: c.tooltipBorder, textStyle: { color: c.tooltipText, fontSize: 12 } },
    legend: { bottom: 0, textStyle: { color: c.text, fontSize: 12 } },
    series: [
      {
        type: 'pie',
        radius: ['52%', '75%'],
        center: ['50%', '43%'],
        label: { show: false },
        itemStyle: { borderRadius: 6, borderColor: props.isDark ? '#111114' : '#ffffff', borderWidth: 2 },
        data: [
          { name: '2xx', value: s.s2xx || 0, itemStyle: { color: '#10b981' } },
          { name: '3xx', value: s.s3xx || 0, itemStyle: { color: '#3b82f6' } },
          { name: '4xx', value: s.s4xx || 0, itemStyle: { color: '#f59e0b' } },
          { name: '5xx', value: s.s5xx || 0, itemStyle: { color: '#f43f5e' } },
        ],
      },
    ],
  }
})

const stackedOption = computed(() => {
  const c = chartColors(props.isDark)
  const list = data.value?.trend || []
  return {
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, backgroundColor: c.tooltipBg, borderColor: c.tooltipBorder, textStyle: { color: c.tooltipText, fontSize: 12 } },
    legend: { top: 0, right: 0, textStyle: { color: c.text, fontSize: 11 } },
    grid: { left: 44, right: 16, top: 32, bottom: 26 },
    xAxis: { type: 'category', data: list.map((i: any) => formatTime(i.ts, props.range)), axisLine: { lineStyle: { color: c.axisLine } }, axisLabel: { color: c.text, fontSize: 11 } },
    yAxis: { type: 'value', splitLine: { lineStyle: { color: c.splitLine } }, axisLabel: { color: c.text, fontSize: 11 } },
    series: [
      { name: '2xx', type: 'bar', stack: 'st', data: list.map((i: any) => i.s2xx), itemStyle: { color: '#10b981' } },
      { name: '3xx', type: 'bar', stack: 'st', data: list.map((i: any) => i.s3xx), itemStyle: { color: '#3b82f6' } },
      { name: '4xx', type: 'bar', stack: 'st', data: list.map((i: any) => i.s4xx), itemStyle: { color: '#f59e0b' } },
      { name: '5xx', type: 'bar', stack: 'st', data: list.map((i: any) => i.s5xx), itemStyle: { color: '#f43f5e' } },
    ],
  }
})
</script>

<template>
  <div class="space-y-4">
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-1">状态码大类占比</h3>
        <p class="text-xs text-[var(--text-muted)] mb-2">全局状态健康度</p>
        <EChart :option="donutOption" height="250px" />
      </div>
      <div class="bento-card p-5 lg:col-span-2">
        <h3 class="text-sm font-semibold mb-1">状态码分时堆叠趋势</h3>
        <p class="text-xs text-[var(--text-muted)] mb-2">点击图例可独立过滤 4xx / 5xx 峰值</p>
        <EChart :option="stackedOption" height="250px" />
      </div>
    </div>

    <!-- Exact codes pills (click any status code to filter table below) -->
    <div class="bento-card p-4 flex flex-wrap items-center gap-2">
      <span class="text-xs text-[var(--text-muted)] mr-1">状态码明细分布（点击筛选）：</span>
      <button
        @click="codeFilter = 0"
        class="mono-num px-2.5 py-1 rounded-full text-xs border transition cursor-pointer"
        :class="codeFilter === 0 ? 'bg-indigo-600 text-white border-indigo-500' : 'bg-[var(--bg-elevated)] border-[var(--border-subtle)] text-[var(--text-secondary)]'"
      >
        全部
      </button>
      <button
        v-for="c in data?.codes || []"
        :key="c.status"
        @click="codeFilter = codeFilter === c.status ? 0 : c.status"
        class="mono-num px-2.5 py-1 rounded-full text-xs border font-medium transition cursor-pointer"
        :class="[
          statusBadgeClass(c.status),
          codeFilter === c.status ? 'ring-2 ring-indigo-500 scale-105' : 'opacity-85 hover:opacity-100'
        ]"
      >
        {{ c.status }} · {{ formatNum(c.pv) }}
      </button>
    </div>

    <!-- Error aggregation table -->
    <div class="bento-card overflow-hidden">
      <div class="p-4 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-2">
          <h3 class="text-sm font-semibold">高频异常请求聚合（400 / 403 / 404 / 499 / 500 / 502 / 504）</h3>
          <span v-if="data?.whitelist_count > 0 && !includeWhitelist" class="px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[11px]">
            已隐藏白名单 IP 报错
          </span>
        </div>
        <div class="flex flex-wrap items-center gap-2 text-xs">
          <label class="inline-flex items-center gap-1.5 text-[var(--text-secondary)] cursor-pointer select-none mr-1">
            <input v-model="includeWhitelist" type="checkbox" class="accent-emerald-500" /> 显示白名单报错
          </label>
          <select v-model="codeFilter" class="mono-num px-2.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
            <option :value="0">全部异常码</option>
            <option :value="400">400</option>
            <option :value="401">401</option>
            <option :value="403">403</option>
            <option :value="404">404</option>
            <option :value="499">499</option>
            <option :value="500">500</option>
            <option :value="502">502</option>
            <option :value="503">503</option>
            <option :value="504">504</option>
          </select>
          <div class="relative">
            <Search class="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input v-model="errSearch" placeholder="搜索域名 / URI / IP" class="pl-8 pr-3 py-1.5 w-44 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
        </div>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
            <tr>
              <th class="py-3 px-4 font-medium">状态码</th>
              <th class="py-3 px-4 font-medium">域名</th>
              <th class="py-3 px-4 font-medium">报错 URI</th>
              <th class="py-3 px-4 font-medium">来源 IP</th>
              <th class="py-3 px-4 font-medium text-right">触发次数</th>
              <th class="py-3 px-4 font-medium text-right">最近触发</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <tr v-for="(e, idx) in pagedErrors" :key="idx" class="group hover:bg-[var(--bg-elevated)]/40">
              <td class="py-3 px-4">
                <span class="mono-num px-2 py-0.5 rounded-full border text-[11px] font-medium" :class="statusBadgeClass(e.status)">{{ e.status }}</span>
              </td>
              <td class="py-3 px-4 font-medium">{{ e.host }}</td>
              <td class="py-3 px-4 mono-num max-w-xs truncate" :title="e.uri">{{ e.uri }}</td>
              <td class="py-3 px-4">
                <button @click="emit('select-ip', e.real_ip)" class="mono-num text-indigo-400 hover:underline cursor-pointer">{{ e.real_ip }}</button>
                <span v-if="e.whitelisted" class="ml-1.5 px-1.5 py-0.2 rounded bg-emerald-500/15 text-emerald-400 text-[10px]">已在白名单</span>
                <span class="text-[11px] text-[var(--text-muted)] ml-1.5">{{ e.location }}</span>
                <button
                  v-if="!e.whitelisted"
                  @click="addWhitelistIP(e.real_ip)"
                  class="opacity-0 group-hover:opacity-100 transition ml-1.5 px-1.5 py-0.2 rounded bg-[var(--bg-elevated)] text-[var(--text-muted)] hover:text-emerald-400 border border-[var(--border-subtle)] text-[10px] cursor-pointer"
                  title="将此 IP 设为白名单（仍记录状态码）"
                >
                  设为白名单
                </button>
              </td>
              <td class="py-3 px-4 text-right mono-num font-semibold text-rose-400">{{ formatNum(e.count) }}</td>
              <td class="py-3 px-4 text-right mono-num text-[var(--text-muted)]">{{ formatFullTime(e.last_ts) }}</td>
            </tr>
            <tr v-if="!pagedErrors.length">
              <td colspan="6" class="py-10 text-center text-[var(--text-muted)]">当前时间窗无匹配异常请求</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="filteredErrors.length" v-model:page="errPage" v-model:page-size="errPageSize" />
    </div>
  </div>
</template>
