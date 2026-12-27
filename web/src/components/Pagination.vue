<script setup lang="ts">
import { computed, watch } from 'vue'
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from 'lucide-vue-next'

const props = defineProps<{
  total: number
  page: number
  pageSize: number
  sizes?: number[]
}>()

const emit = defineEmits<{
  (e: 'update:page', v: number): void
  (e: 'update:pageSize', v: number): void
}>()

const totalPages = computed(() => Math.max(1, Math.ceil(props.total / props.pageSize)))
const sizeOpts = computed(() => props.sizes || [10, 20, 50])

watch(totalPages, (tp) => {
  if (props.page > tp) {
    emit('update:page', tp)
  }
})
</script>

<template>
  <div
    v-if="total > 0"
    class="px-4 py-3 border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--text-muted)]"
  >
    <div class="mono-num">
      共 <span class="text-[var(--text-primary)] font-medium">{{ total }}</span> 条 · 第 {{ page }} / {{ totalPages }} 页
    </div>
    <div class="flex items-center gap-2">
      <select
        :value="pageSize"
        @change="emit('update:pageSize', Number(($event.target as HTMLSelectElement).value)); emit('update:page', 1)"
        class="mono-num px-2 py-1 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)]"
      >
        <option v-for="s in sizeOpts" :key="s" :value="s">{{ s }} 条/页</option>
      </select>
      <div class="inline-flex items-center gap-1">
        <button
          :disabled="page <= 1"
          @click="emit('update:page', 1)"
          title="首页"
          class="p-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] disabled:opacity-40 hover:border-[var(--border-hover)] cursor-pointer disabled:cursor-not-allowed"
        >
          <ChevronsLeft class="w-3.5 h-3.5" />
        </button>
        <button
          :disabled="page <= 1"
          @click="emit('update:page', page - 1)"
          title="上一页"
          class="p-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] disabled:opacity-40 hover:border-[var(--border-hover)] cursor-pointer disabled:cursor-not-allowed"
        >
          <ChevronLeft class="w-3.5 h-3.5" />
        </button>
        <button
          :disabled="page >= totalPages"
          @click="emit('update:page', page + 1)"
          title="下一页"
          class="p-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] disabled:opacity-40 hover:border-[var(--border-hover)] cursor-pointer disabled:cursor-not-allowed"
        >
          <ChevronRight class="w-3.5 h-3.5" />
        </button>
        <button
          :disabled="page >= totalPages"
          @click="emit('update:page', totalPages)"
          title="末页"
          class="p-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] disabled:opacity-40 hover:border-[var(--border-hover)] cursor-pointer disabled:cursor-not-allowed"
        >
          <ChevronsRight class="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  </div>
</template>
