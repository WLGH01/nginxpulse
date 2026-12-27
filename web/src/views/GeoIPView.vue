<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { ShieldAlert, Globe, MapPin, Search } from 'lucide-vue-next'
import EChart from '../components/EChart.vue'
import Pagination from '../components/Pagination.vue'
import { apiFetch, createRequestGuard, isAbortError, formatBytes, formatNum, ispBadgeClass, countryFlag } from '../lib/api'
import { chartColors } from '../lib/echarts'

const props = defineProps<{
  range: string
  host: string
  isDark: boolean
  refreshTick: number
}>()

const emit = defineEmits<{
  (e: 'select-ip', ip: string): void
}>()

const data = ref<any>(null)
const regionScope = ref<'china' | 'world'>('china')
const ipTab = ref<'pv' | 'traffic' | 'suspicious'>('pv')
const ipSearch = ref('')
const ipPage = ref(1)
const ipPageSize = ref(10)

watch([ipTab, ipSearch], () => { ipPage.value = 1 })

const reqGuard = createRequestGuard()

async function load() {
  const { signal, isCurrent } = reqGuard.next()
  try {
    const q = new URLSearchParams({ range: props.range, host: props.host })
    const res = await apiFetch(`/api/geoip?${q}`, { signal })
    if (isCurrent()) data.value = res
  } catch (e) {
    if (!isAbortError(e)) {
      // ignore transient error
    }
  }
}

onBeforeUnmount(() => reqGuard.cancel())

watch(() => [props.range, props.host, props.refreshTick], load, { immediate: true })

const regionBarOption = computed(() => {
  const c = chartColors(props.isDark)
  const list = (regionScope.value === 'china' ? data.value?.provinces : data.value?.countries) || []
  const top = list.slice(0, 12).reverse()
  return {
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: c.tooltipBg,
      borderColor: c.tooltipBorder,
      textStyle: { color: c.tooltipText, fontSize: 12 },
    },
    grid: { left: 72, right: 24, top: 10, bottom: 20 },
    xAxis: { type: 'value', splitLine: { lineStyle: { color: c.splitLine } }, axisLabel: { color: c.text, fontSize: 11 } },
    yAxis: {
      type: 'category',
      data: top.map((i: any) => i.name),
      axisLine: { lineStyle: { color: c.axisLine } },
      axisLabel: { color: c.text, fontSize: 11 },
    },
    series: [
      {
        type: 'bar',
        barWidth: 14,
        data: top.map((i: any) => i.pv),
        itemStyle: { borderRadius: [0, 6, 6, 0], color: '#6366f1' },
      },
    ],
  }
})

const ispOption = computed(() => {
  const c = chartColors(props.isDark)
  const list = (data.value?.isps || []).slice(0, 8)
  const palette = ['#6366f1', '#10b981', '#3b82f6', '#f59e0b', '#f43f5e', '#8b5cf6', '#06b6d4', '#ec4899']
  return {
    tooltip: {
      trigger: 'item',
      backgroundColor: c.tooltipBg,
      borderColor: c.tooltipBorder,
      textStyle: { color: c.tooltipText, fontSize: 12 },
    },
    legend: { bottom: 0, textStyle: { color: c.text, fontSize: 11 } },
    series: [
      {
        type: 'pie',
        radius: ['50%', '74%'],
        center: ['50%', '42%'],
        label: { show: false },
        itemStyle: { borderRadius: 5, borderColor: props.isDark ? '#111114' : '#ffffff', borderWidth: 2 },
        data: list.map((it: any, idx: number) => ({
          name: it.name,
          value: it.pv,
          itemStyle: { color: palette[idx % palette.length] },
        })),
      },
    ],
  }
})

const activeIPs = computed(() => {
  if (!data.value) return []
  let list = data.value.top_pv_ips || []
  if (ipTab.value === 'traffic') list = data.value.top_traffic_ips || []
  if (ipTab.value === 'suspicious') list = data.value.suspicious_ips || []
  const q = ipSearch.value.trim().toLowerCase()
  if (!q) return list
  return list.filter(
    (r: any) =>
      r.ip.toLowerCase().includes(q) ||
      (r.location || '').toLowerCase().includes(q) ||
      (r.isp || '').toLowerCase().includes(q)
  )
})

const pagedIPs = computed(() => {
  const start = (ipPage.value - 1) * ipPageSize.value
  return activeIPs.value.slice(start, start + ipPageSize.value)
})
</script>

<template>
  <div class="space-y-4">
    <!-- Geo distribution + ISP -->
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="bento-card p-5 lg:col-span-2">
        <div class="flex items-center justify-between mb-3">
          <div>
            <h3 class="text-sm font-semibold flex items-center gap-1.5">
              <MapPin class="w-4 h-4 text-indigo-400" /> 访客地域热度分布
            </h3>
            <p class="text-xs text-[var(--text-muted)]">基于 ip2region VectorIndex (512KB) 精准离线解析</p>
          </div>
          <div class="inline-flex rounded-lg p-0.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs">
            <button
              @click="regionScope = 'china'"
              class="px-2.5 py-1 rounded-md transition cursor-pointer"
              :class="regionScope === 'china' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)]'"
            >
              中国省市
            </button>
            <button
              @click="regionScope = 'world'"
              class="px-2.5 py-1 rounded-md transition cursor-pointer"
              :class="regionScope === 'world' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)]'"
            >
              全球国家
            </button>
          </div>
        </div>
        <EChart :option="regionBarOption" height="290px" />
      </div>

      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-1 flex items-center gap-1.5">
          <Globe class="w-4 h-4 text-emerald-400" /> 运营商 / 云厂商分布
        </h3>
        <p class="text-xs text-[var(--text-muted)] mb-2">电信 / 联通 / 移动 / CDN 与云主机</p>
        <EChart :option="ispOption" height="290px" />
      </div>
    </div>

    <!-- IP Rankings -->
    <div class="bento-card overflow-hidden">
      <div class="p-4 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 class="text-sm font-semibold">访客 IP 排行榜与可疑标记</h3>
          <p class="text-xs text-[var(--text-muted)]">点击任意 IP 打开详情抽屉，查看代理链与最近请求明细</p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <div class="relative">
            <Search class="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              v-model="ipSearch"
              placeholder="搜索 IP / 地区 / 运营商"
              class="pl-8 pr-3 py-1.5 w-44 text-xs rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"
            />
          </div>
          <div class="inline-flex rounded-lg p-0.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs">
            <button @click="ipTab = 'pv'" class="px-3 py-1 rounded-md cursor-pointer" :class="ipTab === 'pv' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)]'">
              访问量 Top
            </button>
            <button @click="ipTab = 'traffic'" class="px-3 py-1 rounded-md cursor-pointer" :class="ipTab === 'traffic' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)]'">
              流量消耗 Top
            </button>
            <button @click="ipTab = 'suspicious'" class="px-3 py-1 rounded-md cursor-pointer inline-flex items-center gap-1" :class="ipTab === 'suspicious' ? 'bg-rose-600 text-white' : 'text-[var(--text-secondary)]'">
              <ShieldAlert class="w-3.5 h-3.5" /> 高频异常 IP
            </button>
          </div>
        </div>
      </div>

      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
            <tr>
              <th class="py-3 px-4 font-medium">客户端真实 IP</th>
              <th class="py-3 px-4 font-medium">归属地</th>
              <th class="py-3 px-4 font-medium">运营商</th>
              <th class="py-3 px-4 font-medium text-right">请求数</th>
              <th class="py-3 px-4 font-medium text-right">消耗流量</th>
              <th class="py-3 px-4 font-medium text-right">4xx / 5xx</th>
              <th class="py-3 px-4 font-medium text-right">风险状态</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <tr
              v-for="row in pagedIPs"
              :key="row.ip"
              @click="emit('select-ip', row.ip)"
              class="hover:bg-[var(--bg-elevated)]/50 cursor-pointer transition"
            >
              <td class="py-3 px-4 mono-num font-semibold text-indigo-400">{{ row.ip }}</td>
              <td class="py-3 px-4">{{ countryFlag(row.country) }} {{ row.location }}</td>
              <td class="py-3 px-4">
                <span class="px-2 py-0.5 rounded-full border text-[11px]" :class="ispBadgeClass(row.isp)">{{ row.isp }}</span>
              </td>
              <td class="py-3 px-4 text-right mono-num">{{ formatNum(row.pv) }}</td>
              <td class="py-3 px-4 text-right mono-num">{{ formatBytes(row.bytes_sent) }}</td>
              <td class="py-3 px-4 text-right mono-num">
                <span class="text-amber-400">{{ row.err_4xx }}</span> / <span class="text-rose-400">{{ row.err_5xx }}</span>
              </td>
              <td class="py-3 px-4 text-right">
                <span
                  v-if="row.whitelisted"
                  class="px-2 py-0.5 rounded-full text-[11px] bg-emerald-500/15 text-emerald-400 border border-emerald-500/25"
                >
                  白名单
                </span>
                <span
                  v-else-if="row.suspicious >= 10"
                  class="px-2 py-0.5 rounded-full text-[11px] bg-rose-500/15 text-rose-400 border border-rose-500/25"
                >
                  高危异常 ({{ row.suspicious }})
                </span>
                <span
                  v-else-if="row.suspicious > 0"
                  class="px-2 py-0.5 rounded-full text-[11px] bg-amber-500/15 text-amber-400 border border-amber-500/25"
                >
                  偶发异常 ({{ row.suspicious }})
                </span>
                <span v-else class="text-emerald-400">正常</span>
              </td>
            </tr>
            <tr v-if="!pagedIPs.length">
              <td colspan="7" class="py-10 text-center text-[var(--text-muted)]">当前时间范围暂无匹配记录</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="activeIPs.length" v-model:page="ipPage" v-model:page-size="ipPageSize" />
    </div>
  </div>
</template>
