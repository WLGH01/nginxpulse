<script setup lang="ts">
import { AlertCircle, RefreshCw } from 'lucide-vue-next'

defineProps<{ updated: string; pending: boolean }>()
defineEmits<{ retry: [] }>()
</script>

<template>
  <div role="alert" class="flex items-center gap-2 rounded-xl border border-amber-500/25 bg-amber-500/10 text-amber-800 dark:text-amber-300 text-xs px-3 py-2">
    <AlertCircle class="size-4 shrink-0" />
    <span class="flex-1">{{ updated ? '刷新失败，当前显示 ' + updated + ' 的数据' : '数据加载失败，请检查网络或服务状态' }}</span>
    <button type="button" class="inline-flex items-center gap-1 py-1.5 px-2 rounded-lg hover:bg-amber-500/15 cursor-pointer" :disabled="pending" @click="$emit('retry')">
      <RefreshCw class="size-3.5" :class="{ 'animate-spin': pending }" />重试
    </button>
  </div>
</template>
