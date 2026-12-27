<script setup lang="ts">
import { onMounted, onBeforeUnmount, ref, watch } from 'vue'
import { echarts } from '../lib/echarts'

const props = defineProps<{
  option: Record<string, any>
  height?: string
}>()

const emit = defineEmits<{
  (e: 'chart-click', params: any): void
}>()

const el = ref<HTMLDivElement | null>(null)
let instance: echarts.ECharts | null = null
let ro: ResizeObserver | null = null
let rafId: number | null = null

onMounted(() => {
  if (!el.value) return
  instance = echarts.init(el.value, undefined, { renderer: 'canvas' })
  instance.setOption({ animationDuration: 300, animationDurationUpdate: 200, ...props.option }, true)
  instance.on('click', (params) => emit('chart-click', params))
  ro = new ResizeObserver(() => {
    if (rafId !== null) return
    rafId = requestAnimationFrame(() => {
      rafId = null
      instance?.resize()
    })
  })
  ro.observe(el.value)
})

watch(
  () => props.option,
  (opt) => {
    if (instance && opt) {
      instance.setOption(opt, { replaceMerge: ['series'], lazyUpdate: true })
    }
  }
)

onBeforeUnmount(() => {
  if (rafId !== null) {
    cancelAnimationFrame(rafId)
    rafId = null
  }
  ro?.disconnect()
  instance?.dispose()
  instance = null
})
</script>

<template>
  <div ref="el" :style="{ height: height || '260px', width: '100%' }"></div>
</template>
