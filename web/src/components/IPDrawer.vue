<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { X, ShieldAlert, ShieldCheck, Globe, Server, Ban, Infinity as InfinityIcon, Unlock, Copy, Check, ScrollText } from 'lucide-vue-next'
import { apiFetch, createRequestGuard, isAbortError, formatBytes, formatNum, formatFullTime, statusBadgeClass, ispBadgeClass, countryFlag } from '../lib/api'

const props = defineProps<{
  ip: string | null
  range: string
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'whitelist-updated'): void
  (e: 'inspect-logs', ip: string): void
}>()

const loading = ref(false)
const detail = ref<any>(null)
const banStatus = ref('')
const banErr = ref(false)
const copied = ref(false)

async function copyIP() {
  if (!props.ip) return
  try {
    await navigator.clipboard.writeText(props.ip)
    copied.value = true
    setTimeout(() => { copied.value = false }, 1500)
  } catch {
    // ignore clipboard fallback
  }
}

function handleEsc(e: KeyboardEvent) {
  if (e.key === 'Escape' && props.ip) {
    emit('close')
  }
}

onMounted(() => window.addEventListener('keydown', handleEsc))

async function toggleWhitelist() {
  if (!props.ip || !detail.value) return
  banStatus.value = ''
  banErr.value = false
  const isWL = !!detail.value.whitelisted
  try {
    await apiFetch(isWL ? '/api/whitelist/remove' : '/api/whitelist/add', {
      method: 'POST',
      body: JSON.stringify({ ip: props.ip }),
    })
    detail.value.whitelisted = !isWL
    banStatus.value = !isWL
      ? '已加入白名单（仍完整记录状态码，不再在报错与异常列表中刷屏）'
      : '已移出白名单'
    emit('whitelist-updated')
  } catch (e: any) {
    banErr.value = true
    banStatus.value = e?.message || '操作失败'
  }
}

async function banThisIP(banType: 'temp' | 'perm' = 'temp') {
  if (!props.ip) return
  if (banType === 'perm' && !window.confirm('确定永久封禁 ' + props.ip + ' 吗？')) return
  banStatus.value = ''
  banErr.value = false
  try {
    await apiFetch('/api/bans', {
      method: 'POST',
      body: JSON.stringify({
        ip: props.ip,
        ban_type: banType,
        duration_sec: banType === 'temp' ? 3600 : 0,
        jail: 'npm-auth',
      }),
    })
    banStatus.value = banType === 'perm' ? '已永久封禁此 IP（写入 Nginx 拦截层）' : '已临时封禁此 IP（1 小时）'
    detail.value = await apiFetch(`/api/ip/${encodeURIComponent(props.ip)}?range=${props.range}`)
    emit('whitelist-updated')
  } catch (e: any) {
    banErr.value = true
    banStatus.value = e?.message || '封禁失败'
  }
}

async function unbanThisIP() {
  if (!props.ip) return
  banStatus.value = ''
  banErr.value = false
  try {
    await apiFetch('/api/bans/unban', {
      method: 'POST',
      body: JSON.stringify({ ip: props.ip }),
    })
    banStatus.value = '已解封此 IP'
    detail.value = await apiFetch(`/api/ip/${encodeURIComponent(props.ip)}?range=${props.range}`)
    emit('whitelist-updated')
  } catch (e: any) {
    banErr.value = true
    banStatus.value = e?.message || '解封失败'
  }
}

const reqGuard = createRequestGuard()

watch(
  () => [props.ip, props.range] as const,
  async ([val, rng]) => {
    if (!val) {
      reqGuard.cancel()
      detail.value = null
      return
    }
    const { signal, isCurrent } = reqGuard.next()
    loading.value = true
    try {
      const res = await apiFetch(`/api/ip/${encodeURIComponent(val)}?range=${rng}`, { signal })
      if (isCurrent()) detail.value = res
    } catch (e) {
      if (!isAbortError(e) && isCurrent()) {
        detail.value = null
      }
    } finally {
      if (isCurrent()) loading.value = false
    }
  },
  { immediate: true }
)

onBeforeUnmount(() => {
  window.removeEventListener('keydown', handleEsc)
  reqGuard.cancel()
})
</script>

<template>
  <Teleport to="body">
    <div v-if="ip" class="fixed inset-0 z-50 flex justify-end">
      <div class="fixed inset-0 bg-black/55 backdrop-blur-xs" @click="emit('close')"></div>
      <div
        role="dialog" aria-label="IP 详情" class="relative z-10 w-full max-w-2xl h-full overflow-y-auto overscroll-contain bg-[var(--bg-surface)] border-l border-[var(--border-subtle)] p-4 sm:p-6 shadow-2xl"
      >
        <div class="relative flex flex-col gap-3 pb-4 border-b border-[var(--border-subtle)]">
          <div class="min-w-0 pr-9">
            <div class="flex flex-wrap items-center gap-2">
              <span class="mono-num text-base sm:text-lg font-semibold [overflow-wrap:anywhere]">{{ ip }}</span>
              <button
                @click="copyIP"
                class="p-1 rounded-md hover:bg-[var(--bg-elevated)] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition cursor-pointer"
                :title="copied ? '已复制 IP' : '复制 IP 地址'"
              >
                <Check v-if="copied" class="w-3.5 h-3.5 text-emerald-400" />
                <Copy v-else class="w-3.5 h-3.5" />
              </button>
              <span
                v-if="detail?.whitelisted"
                class="inline-flex items-center gap-1 px-2 py-0.5 text-xs font-medium rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/25"
              >
                <ShieldCheck class="w-3 h-3" /> 白名单 IP
              </span>
              <span
                v-else-if="detail?.ban?.active"
                class="inline-flex items-center gap-1 px-2 py-0.5 text-xs font-medium rounded-full border"
                :class="detail.ban.ban_type === 'perm'
                  ? 'bg-rose-500/15 text-rose-400 border-rose-500/25'
                  : 'bg-amber-500/15 text-amber-400 border-amber-500/25'"
              >
                <InfinityIcon v-if="detail.ban.ban_type === 'perm'" class="w-3 h-3" />
                {{ detail.ban.ban_type === 'perm' ? '已永久封禁' : '已临时封禁' }}
              </span>
              <span
                v-else-if="detail?.suspicious > 0"
                class="inline-flex items-center gap-1 px-2 py-0.5 text-xs font-medium rounded-full bg-rose-500/15 text-rose-400 border border-rose-500/25"
              >
                <ShieldAlert class="w-3 h-3" /> 可疑异常 ({{ detail.suspicious }})
              </span>
            </div>
            <div v-if="detail" class="mt-2 flex flex-wrap items-center gap-2 text-xs text-[var(--text-secondary)]">
              <span class="inline-flex items-center gap-1">
                <Globe class="w-3.5 h-3.5" /> {{ countryFlag(detail.country) }} {{ detail.location }}
              </span>
              <span class="px-2 py-0.5 rounded-full border text-[11px]" :class="ispBadgeClass(detail.isp)">
                {{ detail.isp }}
              </span>
            </div>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <button
              @click="emit('inspect-logs', ip)"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-[var(--bg-elevated)] text-[var(--text-secondary)] border border-[var(--border-subtle)] hover:border-indigo-500/40 hover:text-indigo-400 transition cursor-pointer"
              title="跳转到实时日志并自动过滤该 IP"
            >
              <ScrollText class="w-3.5 h-3.5" /> 查日志
            </button>
            <button
              v-if="detail"
              @click="toggleWhitelist"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border transition cursor-pointer"
              :class="detail.whitelisted
                ? 'bg-zinc-500/10 text-[var(--text-secondary)] border-[var(--border-subtle)] hover:border-amber-500/40'
                : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/25 hover:bg-emerald-500/25'"
            >
              <ShieldCheck class="w-3.5 h-3.5" /> {{ detail.whitelisted ? '移出白名单' : '加入白名单' }}
            </button>
            <template v-if="detail && !detail.whitelisted">
              <button
                v-if="detail?.ban?.active && detail.ban.ban_type === 'temp'"
                @click="banThisIP('perm')"
                class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-rose-500/15 text-rose-400 border border-rose-500/25 hover:bg-rose-500/25 transition cursor-pointer"
              >
                <InfinityIcon class="w-3.5 h-3.5" /> 转为永封
              </button>
              <button
                v-if="detail?.ban?.active"
                @click="unbanThisIP"
                class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-emerald-500/15 text-emerald-400 border border-emerald-500/25 hover:bg-emerald-500/25 transition cursor-pointer"
              >
                <Unlock class="w-3.5 h-3.5" /> 解封
              </button>
              <template v-else>
                <button
                  @click="banThisIP('temp')"
                  class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-amber-500/15 text-amber-400 border border-amber-500/25 hover:bg-amber-500/25 transition cursor-pointer"
                >
                  <Ban class="w-3.5 h-3.5" /> 临时封禁
                </button>
                <button
                  @click="banThisIP('perm')"
                  class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-rose-500/15 text-rose-400 border border-rose-500/25 hover:bg-rose-500/25 transition cursor-pointer"
                >
                  <InfinityIcon class="w-3.5 h-3.5" /> 永封
                </button>
              </template>
            </template>
            <button
              @click="emit('close')" aria-label="关闭 IP 详情"
              class="absolute top-0 right-0 p-2 rounded-lg hover:bg-[var(--bg-elevated)] text-[var(--text-secondary)] transition"
            >
              <X class="w-5 h-5" />
            </button>
          </div>
        </div>
        <div
          v-if="detail?.ban?.active"
          class="mt-3 px-3.5 py-2.5 rounded-xl text-xs border flex flex-wrap items-center justify-between gap-2"
          :class="detail.ban.ban_type === 'perm' ? 'bg-rose-500/10 border-rose-500/25 text-rose-300' : 'bg-amber-500/10 border-amber-500/25 text-amber-300'"
        >
          <span>
            <strong>封禁原因：</strong>{{ detail.ban.reason || '已封禁' }}
          </span>
          <span class="mono-num text-[11px] opacity-85">
            {{ detail.ban.expires_at ? `到期：${formatFullTime(detail.ban.expires_at)}` : '永久有效' }}
          </span>
        </div>

        <div
          v-if="banStatus"
          class="mt-3 px-3 py-2 rounded-lg text-xs border"
          :class="banErr ? 'bg-rose-500/10 border-rose-500/25 text-rose-300' : 'bg-emerald-500/10 border-emerald-500/25 text-emerald-300'"
        >
          {{ banStatus }}
        </div>

        <div v-if="loading" class="mt-6 space-y-3">
          <div class="h-20 rounded-xl skeleton"></div>
          <div class="h-40 rounded-xl skeleton"></div>
        </div>

        <div v-else-if="detail" class="mt-5 space-y-6">
          <!-- KPI strip -->
          <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div class="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <div class="text-xs text-[var(--text-muted)]">请求次数</div>
              <div class="mono-num text-lg font-semibold mt-1">{{ formatNum(detail.pv) }}</div>
            </div>
            <div class="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <div class="text-xs text-[var(--text-muted)]">消耗流量</div>
              <div class="mono-num text-lg font-semibold mt-1">{{ formatBytes(detail.bytes_sent) }}</div>
            </div>
            <div class="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <div class="text-xs text-[var(--text-muted)]">4xx 报错</div>
              <div class="mono-num text-lg font-semibold mt-1 text-amber-400">{{ formatNum(detail.err_4xx) }}</div>
            </div>
            <div class="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <div class="text-xs text-[var(--text-muted)]">5xx 报错</div>
              <div class="mono-num text-lg font-semibold mt-1 text-rose-400">{{ formatNum(detail.err_5xx) }}</div>
            </div>
          </div>

          <!-- Visited Domains & Statuses -->
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div class="p-4 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <div class="text-xs font-medium text-[var(--text-secondary)] mb-3 flex items-center gap-1.5">
                <Server class="w-3.5 h-3.5" /> 访问过的域名
              </div>
              <div class="space-y-2 text-xs">
                <div v-for="h in detail.hosts" :key="h.host" class="flex items-center justify-between gap-2">
                  <span class="truncate font-medium">{{ h.host }}</span>
                  <span class="mono-num text-[var(--text-secondary)] shrink-0">{{ formatNum(h.pv) }} · {{ formatBytes(h.bytes_sent) }}</span>
                </div>
                <div v-if="!detail.hosts?.length" class="text-[var(--text-muted)]">暂无记录</div>
              </div>
            </div>
            <div class="p-4 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <div class="text-xs font-medium text-[var(--text-secondary)] mb-3">状态码分布</div>
              <div class="flex flex-wrap gap-2">
                <span
                  v-for="s in detail.statuses"
                  :key="s.status"
                  class="mono-num px-2.5 py-1 rounded-full text-xs border font-medium"
                  :class="statusBadgeClass(s.status)"
                >
                  {{ s.status }} · {{ formatNum(s.count) }}
                </span>
                <span v-if="!detail.statuses?.length" class="text-xs text-[var(--text-muted)]">暂无记录</span>
              </div>
            </div>
          </div>

          <!-- Recent requests -->
          <div>
            <div class="text-xs font-medium text-[var(--text-secondary)] mb-2.5">最近请求明细（含代理链）</div>
            <div class="space-y-2">
              <div
                v-for="(r, idx) in detail.recent"
                :key="idx"
                class="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs space-y-1"
              >
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="flex items-center gap-2 min-w-0">
                    <span class="mono-num px-1.5 py-0.5 rounded border text-[11px] font-medium" :class="statusBadgeClass(r.status)">
                      {{ r.status }}
                    </span>
                    <span class="mono-num font-semibold text-indigo-400">{{ r.method }}</span>
                    <span class="truncate font-medium">{{ r.host }}{{ r.uri }}</span>
                  </div>
                  <span class="mono-num text-[var(--text-muted)] shrink-0">{{ r.request_ms }}ms · {{ formatBytes(r.bytes_sent) }}</span>
                </div>
                <div class="flex items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
                  <span class="mono-num truncate">{{ r.proxy_chain || '-' }}</span>
                  <span class="mono-num shrink-0">{{ formatFullTime(r.ts) }}</span>
                </div>
              </div>
              <div v-if="!detail.recent?.length" class="text-center py-8 text-xs text-[var(--text-muted)]">暂无明细</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </Teleport>
</template>
