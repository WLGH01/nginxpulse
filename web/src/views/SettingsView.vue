<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { Save, Shield, ShieldCheck, Cpu, Database, KeyRound, Trash2, Plus, X } from 'lucide-vue-next'
import { apiFetch, formatFullTime, formatNum } from '../lib/api'

defineProps<{whitelistOnly:boolean}>()
const emit = defineEmits<{ (e: 'logout'): void }>()

const logPathsText = ref('')
const npmDbPath = ref('')
const detailDays = ref(3)
const detailMaxRows = ref(200000)
const aggDays = ref(90)
const slowLocalMs = ref(800)
const slowFRPMs = ref(2000)
const runtime = ref<any>(null)
const audits = ref<any[]>([])
const saveMsg = ref('')
const cleaning = ref(false)

const credForm = ref({ current_password: '', new_username: '', new_password: '' })
const credMsg = ref('')
const credErr = ref('')

const whitelist = ref<string[]>([])
const resolvedDomains = ref<Record<string, string[]>>({})
const currentIP = ref('')
const wlInput = ref('')
const wlMsg = ref('')
const wlErr = ref('')

async function load() {
  const [s, a] = await Promise.all([apiFetch('/api/settings'), apiFetch('/api/settings/audit')])
  logPathsText.value = (s.log_paths || []).join('\n')
  npmDbPath.value = s.npm_db_path || ''
  detailDays.value = s.detail_retention_days || 3
  detailMaxRows.value = s.detail_max_rows || 200000
  aggDays.value = s.agg_retention_days || 90
  slowLocalMs.value = s.slow_threshold_local_ms || 800
  slowFRPMs.value = s.slow_threshold_frp_ms || 2000
  whitelist.value = s.ip_whitelist || []
  resolvedDomains.value = s.resolved_domains || {}
  currentIP.value = s.current_ip || ''
  runtime.value = s.runtime
  audits.value = a.items || []
}

async function addWhitelistIP(ipStr?: string) {
  const target = (ipStr ?? wlInput.value).trim()
  if (!target) return
  wlMsg.value = ''
  wlErr.value = ''
  try {
    const res = await apiFetch('/api/whitelist/add', {
      method: 'POST',
      body: JSON.stringify({ ip: target }),
    })
    whitelist.value = res.items || []
    resolvedDomains.value = res.resolved_domains || {}
    if (!ipStr) wlInput.value = ''
    wlMsg.value = `已将 ${target} 加入白名单`
  } catch (e: any) {
    wlErr.value = e?.message || '添加失败'
  }
}

async function removeWhitelistIP(ip: string) {
  wlMsg.value = ''
  wlErr.value = ''
  try {
    const res = await apiFetch('/api/whitelist/remove', {
      method: 'POST',
      body: JSON.stringify({ ip }),
    })
    whitelist.value = res.items || []
    resolvedDomains.value = res.resolved_domains || {}
    wlMsg.value = `已将 ${ip} 移出白名单`
  } catch (e: any) {
    wlErr.value = e?.message || '移除失败'
  }
}

function formatWhitelistLabel(entry: string): string {
  if (entry.startsWith('geo:')) {
    return `地区段: ${entry.slice(4).replace('/', ' · ')}`
  }
  const ips = resolvedDomains.value[entry]
  if (ips && ips.length) {
    return `${entry} → ${ips.join(', ')}`
  }
  return entry
}

onMounted(load)

async function saveSettings() {
  saveMsg.value = ''
  const paths = logPathsText.value.split('\n').map((s) => s.trim()).filter(Boolean)
  await apiFetch('/api/settings', {
    method: 'PUT',
    body: JSON.stringify({
      log_paths: paths,
      npm_db_path: npmDbPath.value.trim(),
      detail_retention_days: Number(detailDays.value),
      detail_max_rows: Number(detailMaxRows.value),
      agg_retention_days: Number(aggDays.value),
      slow_threshold_local_ms: Number(slowLocalMs.value),
      slow_threshold_frp_ms: Number(slowFRPMs.value),
    }),
  })
  saveMsg.value = '系统配置已保存并热重载日志监听器'
  await load()
}

async function runCleanup() {
  cleaning.value = true
  saveMsg.value = ''
  try {
    const res = await apiFetch('/api/settings/cleanup', { method: 'POST' })
    saveMsg.value = res.message || '清理完成'
    await load()
  } finally {
    cleaning.value = false
  }
}

async function updateCredentials() {
  credMsg.value = ''
  credErr.value = ''
  try {
    const res = await apiFetch('/api/auth/credentials', {
      method: 'PUT',
      body: JSON.stringify(credForm.value),
    })
    credMsg.value = res.message || '已更新，即将重新登录'
    setTimeout(() => emit('logout'), 1200)
  } catch (e: any) {
    credErr.value = e?.message || '修改失败'
  }
}
</script>

<template>
  <div class="space-y-4">
    <template v-if="!whitelistOnly">
    <!-- Runtime low-memory health strip -->
    <div v-if="runtime" class="grid grid-cols-2 lg:grid-cols-4 gap-4">
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)] flex items-center gap-1.5"><Cpu class="w-3.5 h-3.5 text-emerald-400" /> Go Heap / Sys 内存</div>
        <div class="mono-num text-lg font-semibold mt-1 text-emerald-400">{{ runtime.heap_alloc_mb }} / {{ runtime.sys_mb }} MB</div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">活跃 Goroutines</div>
        <div class="mono-num text-lg font-semibold mt-1">{{ runtime.goroutines }}</div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)] flex items-center gap-1.5"><Database class="w-3.5 h-3.5 text-indigo-400" /> 明细行数 / DB 体积</div>
        <div class="mono-num text-lg font-semibold mt-1">{{ formatNum(runtime.detail_rows) }} <span class="text-xs font-normal text-[var(--text-muted)]">/ {{ runtime.db_size_mb ?? 0 }} MB</span></div>
      </div>
      <div class="bento-card p-4">
        <div class="text-xs text-[var(--text-muted)]">运行时长</div>
        <div class="mono-num text-lg font-semibold mt-1">{{ Math.floor(runtime.uptime_sec / 3600) }}h {{ Math.floor((runtime.uptime_sec % 3600) / 60) }}m</div>
      </div>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <!-- Log & Retention Settings -->
      <div class="bento-card p-5 space-y-4">
        <h3 class="text-sm font-semibold">日志监听、NPM 接管与数据清理策略</h3>
        <div class="space-y-3 text-xs">
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">监听的 Nginx JSON 日志文件路径（每行一个，保存即热重载）</label>
            <textarea
              v-model="logPathsText"
              rows="3"
              placeholder="/srv/npm/data/logs/pulse_access.log"
              class="w-full mono-num p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:border-indigo-500 focus:outline-none"
            ></textarea>
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">Nginx Proxy Manager 数据库路径（只读同步 proxy_host）</label>
            <input
              v-model="npmDbPath"
              placeholder="/srv/npm/data/database.sqlite"
              class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <div class="grid grid-cols-3 gap-3">
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">明细保留(天)</label>
              <input v-model="detailDays" type="number" min="1" max="30" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">明细上限(条)</label>
              <input v-model="detailMaxRows" type="number" step="10000" min="10000" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">聚合保留(天)</label>
              <input v-model="aggDays" type="number" min="7" max="365" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
          </div>
          <div class="grid grid-cols-2 gap-3">
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">本机慢请求阈值 (ms)</label>
              <input v-model="slowLocalMs" type="number" step="100" min="100" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">FRP 跨境慢请求阈值 (ms)</label>
              <input v-model="slowFRPMs" type="number" step="200" min="200" class="w-full mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
          </div>
          <div v-if="saveMsg" class="text-emerald-400">{{ saveMsg }}</div>
          <div class="flex flex-wrap items-center gap-2">
            <button @click="saveSettings" class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-medium cursor-pointer">
              <Save class="w-3.5 h-3.5" /> 保存并热重载
            </button>
            <button @click="runCleanup" :disabled="cleaning" class="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-amber-500/40 text-[var(--text-secondary)] cursor-pointer">
              <Trash2 class="w-3.5 h-3.5 text-amber-400" /> {{ cleaning ? '清理中...' : '立即清理并压缩 DB' }}
            </button>
          </div>
        </div>
      </div>

      <!-- Admin Credentials -->
      <div class="bento-card p-5 space-y-4">
        <h3 class="text-sm font-semibold flex items-center gap-1.5"><KeyRound class="w-4 h-4 text-indigo-400" /> 修改管理员账号与密码</h3>
        <p class="text-xs text-[var(--text-muted)]">修改成功后将递增 Token 版本，自动使所有旧会话失效并要求重新登录。</p>
        <div class="space-y-3 text-xs">
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">当前密码（必填）</label>
            <input v-model="credForm.current_password" type="password" class="w-full px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">新用户名（留空保持不变）</label>
            <input v-model="credForm.new_username" type="text" class="w-full px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">新密码（至少 6 位，留空保持不变）</label>
            <input v-model="credForm.new_password" type="password" class="w-full px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div v-if="credErr" class="text-rose-400">{{ credErr }}</div>
          <div v-if="credMsg" class="text-emerald-400">{{ credMsg }}</div>
          <button @click="updateCredentials" class="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-medium cursor-pointer">
            更新凭证并注销旧会话
          </button>
        </div>
      </div>
    </div>

    </template>
    <template v-else>
    <div class="bento-card p-5 space-y-3">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 class="text-sm font-semibold flex items-center gap-1.5">
            <ShieldCheck class="w-4 h-4 text-emerald-400" /> 自动封禁白名单
          </h3>
          <p class="text-xs text-[var(--text-muted)] mt-0.5">
            白名单免除网站自动封禁，仍记录访问和错误。支持 IP、网段、动态域名（每 2 分钟刷新）和地区运营商。手动封禁及 SSH、MCP 等独立规则仍然有效。</p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button
            v-if="currentIP"
            @click="addWhitelistIP(currentIP)"
            :disabled="whitelist.includes(currentIP)"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border transition cursor-pointer disabled:opacity-50 disabled:cursor-default"
            :class="whitelist.includes(currentIP)
              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
              : 'bg-emerald-600 hover:bg-emerald-500 text-white border-emerald-500'"
          >
            <Plus class="w-3.5 h-3.5" />
            {{ whitelist.includes(currentIP) ? `当前 IP (${currentIP}) 已在白名单` : `一键添加当前 IP (${currentIP})` }}
          </button>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2 text-xs">
        <input
          v-model="wlInput"
          @keyup.enter="addWhitelistIP()"
          placeholder="输入 IP / CIDR / 动态域名 / 地区段（例如 192.0.2.10, geo:省份/运营商）"
          class="flex-1 min-w-[240px] mono-num px-3 py-2 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:border-indigo-500 focus:outline-none"
        />
        <button @click="addWhitelistIP()" class="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-medium cursor-pointer">
          <Plus class="w-3.5 h-3.5" /> 添加白名单
        </button>
      </div>

      <div v-if="wlErr" class="text-xs text-rose-400">{{ wlErr }}</div>
      <div v-if="wlMsg" class="text-xs text-emerald-400">{{ wlMsg }}</div>

      <div v-if="whitelist.length" class="flex flex-wrap gap-2 pt-1">
        <span
          v-for="ip in whitelist"
          :key="ip"
          class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs mono-num border"
          :class="ip.startsWith('geo:')
            ? 'bg-indigo-500/10 text-indigo-400 border-indigo-500/25'
            : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'"
        >
          {{ formatWhitelistLabel(ip) }}
          <button @click="removeWhitelistIP(ip)" class="hover:text-rose-400 cursor-pointer" title="移出白名单">
            <X class="w-3 h-3" />
          </button>
        </span>
      </div>
      <div v-else class="text-xs text-[var(--text-muted)]">暂未配置白名单 IP</div>
    </div>

    </template>
    <template v-if="!whitelistOnly">
    <div class="bento-card overflow-hidden">
      <div class="p-4 border-b border-[var(--border-subtle)] flex items-center gap-2">
        <Shield class="w-4 h-4 text-emerald-400" />
        <h3 class="text-sm font-semibold">登录安全审计与防爆破告警</h3>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
            <tr>
              <th class="py-2.5 px-4 font-medium">时间</th>
              <th class="py-2.5 px-4 font-medium">来源 IP</th>
              <th class="py-2.5 px-4 font-medium">尝试账号</th>
              <th class="py-2.5 px-4 font-medium">结果</th>
              <th class="py-2.5 px-4 font-medium">User-Agent</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <tr v-for="a in audits" :key="a.id">
              <td class="py-2.5 px-4 mono-num text-[var(--text-muted)]">{{ formatFullTime(a.created_at) }}</td>
              <td class="py-2.5 px-4 mono-num">{{ a.ip }}</td>
              <td class="py-2.5 px-4 font-medium">{{ a.username }}</td>
              <td class="py-2.5 px-4">
                <span v-if="a.success === 1" class="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400">登录成功</span>
                <span v-else-if="a.success === 2" class="px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-400">触发爆破锁定</span>
                <span v-else class="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-400">密码错误</span>
              </td>
              <td class="py-2.5 px-4 text-[var(--text-muted)] max-w-xs truncate">{{ a.user_agent }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
    </template>
  </div>
</template>
