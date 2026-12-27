<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{
  values: number[]
  color?: string
}>()

const pathD = computed(() => {
  const vals = props.values?.length ? props.values : [0, 0]
  const max = Math.max(...vals, 1)
  const min = Math.min(...vals, 0)
  const span = max - min || 1
  const w = 100
  const h = 28
  const step = vals.length > 1 ? w / (vals.length - 1) : w
  return vals
    .map((v, i) => {
      const x = (i * step).toFixed(1)
      const y = (h - ((v - min) / span) * (h - 4) - 2).toFixed(1)
      return `${i === 0 ? 'M' : 'L'}${x},${y}`
    })
    .join(' ')
})

const areaD = computed(() => `${pathD.value} L100,28 L0,28 Z`)
const stroke = computed(() => props.color || '#6366f1')
</script>

<template>
  <svg viewBox="0 0 100 28" preserveAspectRatio="none" class="w-24 h-7 overflow-visible">
    <path :d="areaD" :fill="stroke" fill-opacity="0.12" />
    <path :d="pathD" fill="none" :stroke="stroke" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
  </svg>
</template>
