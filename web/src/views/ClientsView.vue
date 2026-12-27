<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { Bot, Link2 } from 'lucide-vue-next'
import EChart from '../components/EChart.vue'
import { apiFetch, createRequestGuard, isAbortError, formatNum } from '../lib/api'
import { chartColors } from '../lib/echarts'

const props = defineProps<{
  range: string
  host: string
  isDark: boolean
  refreshTick: number
}>()

const data = ref<any>(null)
const reqGuard = createRequestGuard()

async function load() {
  const { signal, isCurrent } = reqGuard.next()
  try {
    const q = new URLSearchParams({ range: props.range, host: props.host })
    const res = await apiFetch(`/api/clients?${q}`, { signal })
    if (isCurrent()) data.value = res
  } catch (e) {
    if (!isAbortError(e)) {
      // ignore transient error
    }
  }
}

onBeforeUnmount(() => reqGuard.cancel())

watch(() => [props.range, props.host, props.refreshTick], load, { immediate: true })

function makePie(items: any[]) {
  const c = chartColors(props.isDark)
  const palette = ['#6366f1', '#10b981', '#3b82f6', '#f59e0b', '#f43f5e', '#8b5cf6', '#06b6d4']
  return {
    tooltip: { trigger: 'item', backgroundColor: c.tooltipBg, borderColor: c.tooltipBorder, textStyle: { color: c.tooltipText, fontSize: 12 } },
    legend: { bottom: 0, textStyle: { color: c.text, fontSize: 11 } },
    series: [
      {
        type: 'pie',
        radius: ['48%', '72%'],
        center: ['50%', '42%'],
        label: { show: false },
        itemStyle: { borderRadius: 5, borderColor: props.isDark ? '#111114' : '#ffffff', borderWidth: 2 },
        data: (items || []).map((i, idx) => ({ name: i.name, value: i.pv, itemStyle: { color: palette[idx % palette.length] } })),
      },
    ],
  }
}

const osOption = computed(() => makePie(data.value?.os || []))
const browserOption = computed(() => makePie(data.value?.browsers || []))
const deviceOption = computed(() => makePie(data.value?.devices || []))

const botRatio = computed(() => {
  const h = data.value?.human_pv || 0
  const b = data.value?.bot_pv || 0
  return h + b > 0 ? ((b / (h + b)) * 100).toFixed(1) : '0.0'
})

const directRatio = computed(() => {
  const d = data.value?.direct_pv || 0
  const e = data.value?.external_pv || 0
  return d + e > 0 ? ((d / (d + e)) * 100).toFixed(1) : '0.0'
})
</script>

<template>
  <div class="space-y-4">
    <!-- 3 Pie Charts -->
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-1">操作系统分布</h3>
        <p class="text-xs text-[var(--text-muted)] mb-2">真实访客 OS 统计</p>
        <EChart :option="osOption" height="230px" />
      </div>
      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-1">浏览器 / 客户端</h3>
        <p class="text-xs text-[var(--text-muted)] mb-2">含媒体客户端与微信内置</p>
        <EChart :option="browserOption" height="230px" />
      </div>
      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-1">设备与流量形态</h3>
        <p class="text-xs text-[var(--text-muted)] mb-2">PC / 移动端 / 平板 / App / 爬虫脚本</p>
        <EChart :option="deviceOption" height="230px" />
      </div>
    </div>

    <!-- Bots + Referers -->
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div class="bento-card p-5">
        <div class="flex items-center justify-between mb-3">
          <h3 class="text-sm font-semibold flex items-center gap-1.5">
            <Bot class="w-4 h-4 text-amber-400" /> 爬虫、脚本工具与空 UA 识别
          </h3>
          <span class="mono-num text-xs px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-400 border border-amber-500/25">
            自动化流量占比 {{ botRatio }}%
          </span>
        </div>
        <div class="space-y-2 text-xs">
          <div v-for="b in data?.bots || []" :key="b.name" class="flex items-center justify-between p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <span class="mono-num font-medium">{{ b.name }}</span>
            <span class="mono-num text-[var(--text-secondary)]">{{ formatNum(b.pv) }} 次</span>
          </div>
          <div v-if="!data?.bots?.length" class="text-center py-8 text-[var(--text-muted)]">未检测到爬虫或脚本请求</div>
        </div>
      </div>

      <div class="bento-card p-5">
        <div class="flex items-center justify-between mb-3">
          <h3 class="text-sm font-semibold flex items-center gap-1.5">
            <Link2 class="w-4 h-4 text-blue-400" /> 来源页面 (Referer) 与防盗链分析
          </h3>
          <span class="mono-num text-xs px-2 py-0.5 rounded-full bg-blue-500/15 text-blue-400 border border-blue-500/25">
            直接访问 {{ directRatio }}%
          </span>
        </div>
        <div class="space-y-2 text-xs">
          <div v-for="r in data?.referers || []" :key="r.name" class="flex items-center justify-between p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <span class="mono-num font-medium truncate">{{ r.name }}</span>
            <span class="mono-num text-[var(--text-secondary)] shrink-0">{{ formatNum(r.pv) }} 次</span>
          </div>
          <div v-if="!data?.referers?.length" class="text-center py-8 text-[var(--text-muted)]">暂无外部来源域名</div>
        </div>
      </div>
    </div>
  </div>
</template>
