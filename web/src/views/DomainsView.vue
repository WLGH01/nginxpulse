<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import {
  Plus, RefreshCw, Trash2, Edit3, Lock, Zap, Shield, ArrowLeft, Search, ExternalLink, X,
  Server, KeyRound, ArrowRightLeft, Upload, Sparkles, CheckCircle2, AlertCircle, Eye, Network
} from 'lucide-vue-next'
import { apiFetch, createRequestGuard, isAbortError, formatBytes, formatNum, formatFullTime, statusBadgeClass } from '../lib/api'

const props = defineProps<{
  certificates: boolean
  range: string
  refreshTick: number
}>()

const emit = defineEmits<{
  (e: 'select-ip', ip: string): void
  (e: 'domains-updated'): void
}>()

type SubTab = 'proxies' | 'certs' | 'extras'
const subTab = ref<SubTab>(props.certificates ? 'certs' : 'proxies')

const proxyHosts = ref<any[]>([])
const certs = ref<any[]>([])
const certLastRenew = ref(0)
const redirs = ref<any[]>([])
const deadHosts = ref<any[]>([])
const streams = ref<any[]>([])
const accessLists = ref<any[]>([])
const discoveredDomains = ref<any[]>([])

const previewConfig = ref('')
const showPreviewModal = ref(false)

const busyMsg = ref('')
const errMsg = ref('')
const reloading = ref(false)
const migrating = ref(false)

// Proxy hosts filter & search
const proxySearch = ref('')
const proxyFilter = ref<'all' | 'enabled' | 'disabled' | 'tunnel' | 'no_ssl'>('all')

const filteredProxyHosts = computed(() => {
  const q = proxySearch.value.trim().toLowerCase()
  return proxyHosts.value.filter((p) => {
    if (proxyFilter.value === 'enabled' && !p.enabled) return false
    if (proxyFilter.value === 'disabled' && p.enabled) return false
    if (proxyFilter.value === 'tunnel' && p.link_type !== 'frp' && p.link_type !== 'tunnel') return false
    if (proxyFilter.value === 'no_ssl' && p.certificate_id && certMap.value[p.certificate_id]) return false
    if (!q) return true
    const domains = (p.domain_names || []).join(' ').toLowerCase()
    const target = `${p.forward_host}:${p.forward_port}`.toLowerCase()
    return (
      domains.includes(q) ||
      (p.alias || '').toLowerCase().includes(q) ||
      (p.group_tag || '').toLowerCase().includes(q) ||
      target.includes(q)
    )
  })
})

function closeAllModals() {
  showProxyModal.value = false
  showLEModal.value = false
  showCustomCertModal.value = false
  showRedirModal.value = false
  showDeadModal.value = false
  showStreamModal.value = false
  showALModal.value = false
  showPreviewModal.value = false
}

function handleEscModal(e: KeyboardEvent) {
  if (e.key === 'Escape' && anyModalOpen()) {
    closeAllModals()
  }
}

onMounted(() => window.addEventListener('keydown', handleEscModal))

// Single-domain analytics drilldown
const selectedHost = ref<string | null>(null)
const detail = ref<any>(null)
const detailLoading = ref(false)

// Proxy Host Modal
const showProxyModal = ref(false)
const proxyForm = ref<any>({
  id: 0,
  domains_text: '',
  alias: '',
  group_tag: '',
  forward_scheme: 'http',
  forward_host: '127.0.0.1',
  forward_port: 8080,
  certificate_id: 0,
  ssl_forced: true,
  http2_support: true,
  websocket: true,
  hsts_enabled: false,
  block_exploits: true,
  caching_enabled: false,
  client_max_body: '100m',
  proxy_timeout: 60,
  link_type: 'local',
  custom_locations: [] as any[],
  access_list_id: 0,
  advanced_config: '',
  enabled: true,
})

// Cert Modals
const showLEModal = ref(false)
const leForm = ref({ domains_text: '', email: '', challenge: 'http-01', cf_token: '' })
const showCustomCertModal = ref(false)
const customCertForm = ref({ name: '', cert_pem: '', key_pem: '' })

// Redir, DeadHost, Stream & Access List Modals
const showRedirModal = ref(false)
const redirForm = ref({ domains_text: '', forward_scheme: 'https', forward_domain: '', http_code: 301, preserve_path: true, certificate_id: 0 })
const showDeadModal = ref(false)
const deadForm = ref({ domains_text: '', certificate_id: 0, ssl_forced: true })
const showStreamModal = ref(false)
const streamForm = ref({ incoming_port: 3306, forwarding_host: '127.0.0.1', forwarding_port: 3306, tcp_forwarding: true, udp_forwarding: false, remark: '' })
const showALModal = ref(false)
const alForm = ref({ name: '', allow_ips: '', deny_ips: '', auth_user: '', auth_pass: '' })

const reqGuard = createRequestGuard()
let initialLoaded = false

function anyModalOpen(): boolean {
  return (
    showProxyModal.value ||
    showLEModal.value ||
    showCustomCertModal.value ||
    showRedirModal.value ||
    showDeadModal.value ||
    showStreamModal.value ||
    showALModal.value ||
    showPreviewModal.value
  )
}

async function loadAll(onlyActiveTab = false) {
  const { signal, isCurrent } = reqGuard.next()
  try {
    if (!onlyActiveTab || !initialLoaded) {
      const [p, c, rd, dh, st, al, d] = await Promise.all([
        apiFetch(`/api/proxy/hosts?range=${props.range}`, { signal }),
        apiFetch('/api/proxy/certs', { signal }),
        apiFetch('/api/proxy/redirs', { signal }),
        apiFetch('/api/proxy/dead-hosts', { signal }),
        apiFetch('/api/proxy/streams', { signal }),
        apiFetch('/api/proxy/access-lists', { signal }),
        apiFetch(`/api/domains?range=${props.range}`, { signal }),
      ])
      if (!isCurrent()) return
      proxyHosts.value = p.items || []
      certs.value = c.items || []
      certLastRenew.value = c.cert_last_renew || 0
      redirs.value = rd.items || []
      deadHosts.value = dh.items || []
      streams.value = st.items || []
      accessLists.value = al.items || []
      discoveredDomains.value = (d.domains || []).filter((x: any) => x.auto_discovered)
      initialLoaded = true
      return
    }

    if (subTab.value === 'certs') {
      const c = await apiFetch('/api/proxy/certs', { signal })
      if (!isCurrent()) return
      certs.value = c.items || []
      certLastRenew.value = c.cert_last_renew || 0
    } else if (subTab.value === 'proxies') {
      const [p, d] = await Promise.all([
        apiFetch(`/api/proxy/hosts?range=${props.range}`, { signal }),
        apiFetch(`/api/domains?range=${props.range}`, { signal }),
      ])
      if (!isCurrent()) return
      proxyHosts.value = p.items || []
      discoveredDomains.value = (d.domains || []).filter((x: any) => x.auto_discovered)
    } else {
      const [rd, dh, st, al] = await Promise.all([
        apiFetch('/api/proxy/redirs', { signal }),
        apiFetch('/api/proxy/dead-hosts', { signal }),
        apiFetch('/api/proxy/streams', { signal }),
        apiFetch('/api/proxy/access-lists', { signal }),
      ])
      if (!isCurrent()) return
      redirs.value = rd.items || []
      deadHosts.value = dh.items || []
      streams.value = st.items || []
      accessLists.value = al.items || []
    }
  } catch (e) {
    if (!isAbortError(e)) {
      // preserve current table on transient error
    }
  }
}

onBeforeUnmount(() => {
  window.removeEventListener('keydown', handleEscModal)
  reqGuard.cancel()
})

watch(
  () => props.range,
  () => { loadAll(false) },
  { immediate: true }
)

watch(
  () => props.refreshTick,
  () => {
    if (!anyModalOpen()) {
      loadAll(true)
    }
  }
)

const certMap = computed(() => {
  const m: Record<number, any> = {}
  for (const c of certs.value) m[c.id] = c
  return m
})

function daysLeft(exp: number): number {
  if (!exp) return 0
  return Math.floor((exp - Date.now() / 1000) / 86400)
}

function certificateExpiry(exp: number) {
  if (!exp) return '有效期未知'
  const days = daysLeft(exp)
  return days < 0 ? '已过期' : days === 0 ? '不足 1 天' : '剩余 ' + days + ' 天'
}

function openCreateProxy() {
  proxyForm.value = {
    id: 0,
    domains_text: '',
    alias: '',
    group_tag: '',
    forward_scheme: 'http',
    forward_host: '127.0.0.1',
    forward_port: 8080,
    certificate_id: certs.value[0]?.id || 0,
    ssl_forced: true,
    http2_support: true,
    websocket: true,
    hsts_enabled: false,
    block_exploits: true,
    caching_enabled: false,
    client_max_body: '100m',
    proxy_timeout: 60,
    link_type: 'local',
    custom_locations: [],
    access_list_id: 0,
    advanced_config: '',
    enabled: true,
  }
  showProxyModal.value = true
}

function openEditProxy(p: any) {
  proxyForm.value = {
    ...p,
    proxy_timeout: p.proxy_timeout || 60,
    link_type: p.link_type || 'local',
    custom_locations: JSON.parse(JSON.stringify(p.custom_locations || [])),
    domains_text: (p.domain_names || []).join(', '),
  }
  showProxyModal.value = true
}

function addCustomLocation() {
  proxyForm.value.custom_locations.push({
    path: '/api',
    forward_scheme: 'http',
    forward_host: '127.0.0.1',
    forward_port: 8080,
    advanced_config: '',
  })
}

async function openPreview(id: number) {
  const res = await apiFetch(`/api/proxy/hosts/${id}/preview`)
  previewConfig.value = res.config || ''
  showPreviewModal.value = true
}

async function saveProxy() {
  errMsg.value = ''
  busyMsg.value = ''
  const doms = proxyForm.value.domains_text
    .split(/[\n,;\s]+/)
    .map((s: string) => s.trim().toLowerCase())
    .filter(Boolean)
  const payload = {
    ...proxyForm.value,
    domain_names: doms,
    forward_port: Number(proxyForm.value.forward_port),
    proxy_timeout: Number(proxyForm.value.proxy_timeout || 60),
    certificate_id: Number(proxyForm.value.certificate_id),
    access_list_id: Number(proxyForm.value.access_list_id),
    custom_locations: (proxyForm.value.custom_locations || []).map((l: any) => ({
      ...l,
      forward_port: Number(l.forward_port),
    })),
  }
  try {
    if (payload.id) {
      await apiFetch(`/api/proxy/hosts/${payload.id}`, { method: 'PUT', body: JSON.stringify(payload) })
    } else {
      await apiFetch('/api/proxy/hosts', { method: 'POST', body: JSON.stringify(payload) })
    }
    showProxyModal.value = false
    busyMsg.value = '代理主机已保存并完成 Nginx 配置校验与热重载'
    await loadAll()
    emit('domains-updated')
  } catch (e: any) {
    errMsg.value = e?.message || '保存失败'
  }
}

async function toggleProxy(p: any) {
  errMsg.value = ''
  try {
    await apiFetch(`/api/proxy/hosts/${p.id}`, {
      method: 'PUT',
      body: JSON.stringify({ ...p, enabled: !p.enabled }),
    })
    await loadAll()
    emit('domains-updated')
  } catch (e: any) {
    errMsg.value = e?.message || '切换失败'
  }
}

async function deleteProxy(id: number) {
  if (!confirm('确认删除此代理主机并重载 Nginx？')) return
  errMsg.value = ''
  try {
    await apiFetch(`/api/proxy/hosts/${id}`, { method: 'DELETE' })
    busyMsg.value = '已删除代理主机并重载 Nginx'
    await loadAll()
    emit('domains-updated')
  } catch (e: any) {
    errMsg.value = e?.message || '删除失败'
  }
}

async function reloadNginx() {
  reloading.value = true
  errMsg.value = ''
  busyMsg.value = ''
  try {
    await apiFetch('/api/proxy/reload', { method: 'POST' })
    busyMsg.value = 'nginx -t 校验通过，已安全热重载全部反代配置'
  } catch (e: any) {
    errMsg.value = e?.message || '重载失败'
  } finally {
    reloading.value = false
  }
}

async function migrateFromNPM() {
  migrating.value = true
  errMsg.value = ''
  busyMsg.value = ''
  try {
    const res = await apiFetch('/api/domains/migrate-npm', {
      method: 'POST',
      body: JSON.stringify({ reload_nginx: true }),
    })
    busyMsg.value = `迁移完成：导入 ${res.proxies_imported} 个代理主机、${res.certs_imported} 张证书、${res.access_imported} 个访问控制列表`
    await loadAll()
    emit('domains-updated')
  } catch (e: any) {
    errMsg.value = e?.message || 'NPM 迁移失败'
  } finally {
    migrating.value = false
  }
}

async function requestLE() {
  errMsg.value = ''
  busyMsg.value = '正在调用 Certbot 申请 Let\'s Encrypt 证书，请稍候...'
  try {
    const doms = leForm.value.domains_text.split(/[\n,;\s]+/).map((s) => s.trim()).filter(Boolean)
    await apiFetch('/api/proxy/certs/letsencrypt', {
      method: 'POST',
      body: JSON.stringify({
        domains: doms,
        email: leForm.value.email,
        challenge: leForm.value.challenge,
        cf_token: leForm.value.cf_token,
      }),
    })
    showLEModal.value = false
    busyMsg.value = 'Let\'s Encrypt 证书申请成功（已纳入每日自动续期）'
    await loadAll()
  } catch (e: any) {
    busyMsg.value = ''
    errMsg.value = e?.message || '申请失败'
  }
}

async function uploadCustomCert() {
  errMsg.value = ''
  try {
    await apiFetch('/api/proxy/certs/custom', {
      method: 'POST',
      body: JSON.stringify(customCertForm.value),
    })
    showCustomCertModal.value = false
    customCertForm.value = { name: '', cert_pem: '', key_pem: '' }
    busyMsg.value = '自定义证书已导入'
    await loadAll()
  } catch (e: any) {
    errMsg.value = e?.message || '导入失败'
  }
}

async function renewCerts() {
  errMsg.value = ''
  busyMsg.value = '正在执行 Certbot 证书续期检查...'
  try {
    const res = await apiFetch('/api/proxy/certs/renew', { method: 'POST' })
    busyMsg.value = res.message || '续期检查完成'
    await loadAll()
  } catch (e: any) {
    busyMsg.value = ''
    errMsg.value = e?.message || '续期失败'
  }
}

async function deleteCert(id: number) {
  if (!confirm('确认删除此证书？绑定该证书的站点将回退为 HTTP。')) return
  await apiFetch(`/api/proxy/certs/${id}`, { method: 'DELETE' })
  await loadAll()
}

async function createRedir() {
  const doms = redirForm.value.domains_text.split(/[\n,;\s]+/).map((s) => s.trim()).filter(Boolean)
  try {
    await apiFetch('/api/proxy/redirs', {
      method: 'POST',
      body: JSON.stringify({
        domain_names: doms,
        forward_scheme: redirForm.value.forward_scheme,
        forward_domain: redirForm.value.forward_domain,
        http_code: Number(redirForm.value.http_code),
        preserve_path: redirForm.value.preserve_path,
        certificate_id: Number(redirForm.value.certificate_id),
      }),
    })
    showRedirModal.value = false
    await loadAll()
  } catch (e: any) {
    errMsg.value = e?.message || '创建失败'
  }
}

async function deleteRedir(id: number) {
  await apiFetch(`/api/proxy/redirs/${id}`, { method: 'DELETE' })
  await loadAll()
}

async function createDeadHost() {
  const doms = deadForm.value.domains_text.split(/[\n,;\s]+/).map((s) => s.trim()).filter(Boolean)
  try {
    await apiFetch('/api/proxy/dead-hosts', {
      method: 'POST',
      body: JSON.stringify({ domain_names: doms, certificate_id: Number(deadForm.value.certificate_id), ssl_forced: deadForm.value.ssl_forced }),
    })
    showDeadModal.value = false
    deadForm.value = { domains_text: '', certificate_id: 0, ssl_forced: true }
    await loadAll()
  } catch (e: any) {
    errMsg.value = e?.message || '创建失败'
  }
}

async function deleteDeadHost(id: number) {
  await apiFetch(`/api/proxy/dead-hosts/${id}`, { method: 'DELETE' })
  await loadAll()
}

async function createStream() {
  try {
    await apiFetch('/api/proxy/streams', {
      method: 'POST',
      body: JSON.stringify({
        ...streamForm.value,
        incoming_port: Number(streamForm.value.incoming_port),
        forwarding_port: Number(streamForm.value.forwarding_port),
      }),
    })
    showStreamModal.value = false
    await loadAll()
  } catch (e: any) {
    errMsg.value = e?.message || '创建失败'
  }
}

async function deleteStream(id: number) {
  await apiFetch(`/api/proxy/streams/${id}`, { method: 'DELETE' })
  await loadAll()
}

async function createAccessList() {
  const users = alForm.value.auth_user && alForm.value.auth_pass
    ? [{ username: alForm.value.auth_user, password: alForm.value.auth_pass }]
    : []
  try {
    await apiFetch('/api/proxy/access-lists', {
      method: 'POST',
      body: JSON.stringify({
        name: alForm.value.name,
        allow_ips: alForm.value.allow_ips,
        deny_ips: alForm.value.deny_ips,
        basic_auth_users: users,
      }),
    })
    showALModal.value = false
    alForm.value = { name: '', allow_ips: '', deny_ips: '', auth_user: '', auth_pass: '' }
    await loadAll()
  } catch (e: any) {
    errMsg.value = e?.message || '创建失败'
  }
}

async function deleteAccessList(id: number) {
  await apiFetch(`/api/proxy/access-lists/${id}`, { method: 'DELETE' })
  await loadAll()
}

async function openDetail(host: string) {
  selectedHost.value = host
  detailLoading.value = true
  try {
    detail.value = await apiFetch(`/api/domains/${encodeURIComponent(host)}/detail?range=${props.range}`)
  } finally {
    detailLoading.value = false
  }
}
</script>

<template>
  <!-- Single-domain analytics drilldown -->
  <div v-if="selectedHost" class="space-y-4">
    <div class="flex items-center justify-between">
      <button
        @click="selectedHost = null"
        class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--border-hover)] cursor-pointer"
      >
        <ArrowLeft class="w-3.5 h-3.5" /> 返回代理与域名列表
      </button>
      <div class="mono-num text-sm font-semibold">{{ selectedHost }} · 单域名流量深度视图</div>
    </div>

    <div v-if="detailLoading" class="h-64 bento-card skeleton"></div>
    <div v-else-if="detail" class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-3">热门 URI 排行</h3>
        <div class="space-y-2 text-xs">
          <div v-for="u in detail.top_uris" :key="u.uri" class="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <span class="mono-num truncate font-medium">{{ u.uri }}</span>
            <span class="mono-num text-[var(--text-secondary)] shrink-0">{{ formatNum(u.pv) }} 次 · {{ formatBytes(u.bytes_sent) }} · {{ u.avg_ms }}ms</span>
          </div>
          <div v-if="!detail.top_uris?.length" class="text-center py-6 text-[var(--text-muted)]">暂无数据</div>
        </div>
      </div>

      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-3">高频访客 IP</h3>
        <div class="space-y-2 text-xs">
          <div v-for="ip in detail.top_ips" :key="ip.ip" class="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <div class="flex items-center gap-2 min-w-0">
              <button @click="emit('select-ip', ip.ip)" class="mono-num text-indigo-400 hover:underline cursor-pointer">{{ ip.ip }}</button>
              <span class="text-[var(--text-muted)] truncate">{{ ip.location }} · {{ ip.isp }}</span>
            </div>
            <span class="mono-num shrink-0">{{ formatNum(ip.pv) }} 次 · {{ formatBytes(ip.bytes_sent) }}</span>
          </div>
          <div v-if="!detail.top_ips?.length" class="text-center py-6 text-[var(--text-muted)]">暂无数据</div>
        </div>
      </div>

      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-3">最慢请求 Top 15</h3>
        <div class="space-y-2 text-xs max-h-80 overflow-y-auto">
          <div v-for="(l, idx) in detail.slow_logs" :key="idx" class="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <div class="min-w-0">
              <div class="mono-num truncate">{{ l.method }} {{ l.uri }}</div>
              <div class="text-[11px] text-[var(--text-muted)]">{{ l.real_ip }} · {{ l.location }} · 上游 {{ l.upstream_ms }}ms</div>
            </div>
            <span class="mono-num text-amber-400 font-semibold shrink-0">{{ l.request_ms }}ms</span>
          </div>
        </div>
      </div>

      <div class="bento-card p-5">
        <h3 class="text-sm font-semibold mb-3">最近报错记录</h3>
        <div class="space-y-2 text-xs max-h-80 overflow-y-auto">
          <div v-for="(l, idx) in detail.err_logs" :key="idx" class="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-[var(--bg-elevated)]/60">
            <div class="flex items-center gap-2 min-w-0">
              <span class="mono-num px-1.5 py-0.5 rounded border text-[11px]" :class="statusBadgeClass(l.status)">{{ l.status }}</span>
              <span class="mono-num truncate">{{ l.uri }}</span>
            </div>
            <span class="mono-num text-[var(--text-muted)] shrink-0">{{ formatFullTime(l.ts) }}</span>
          </div>
          <div v-if="!detail.err_logs?.length" class="text-center py-6 text-[var(--text-muted)]">该域名无报错</div>
        </div>
      </div>
    </div>
  </div>

  <!-- Main Proxy + SSL + Redirects Management -->
  <div v-else class="space-y-4">
    <!-- Header & Sub-Tabs -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div v-if="!certificates" class="inline-flex flex-wrap rounded-xl p-1 bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-xs">
        <button
          @click="subTab = 'proxies'"
          class="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg font-medium transition cursor-pointer"
          :class="subTab === 'proxies' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'"
        >
          <Server class="w-3.5 h-3.5" /> 代理主机 ({{ proxyHosts.length }})
        </button>
        <button
          @click="subTab = 'extras'"
          class="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg font-medium transition cursor-pointer"
          :class="subTab === 'extras' ? 'bg-indigo-600 text-white' : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'"
        >
          <ArrowRightLeft class="w-3.5 h-3.5" /> 重定向与访问控制
        </button>
      </div>

      <div v-if="!certificates" class="flex flex-wrap items-center gap-2">
        <button
          @click="migrateFromNPM"
          :disabled="migrating"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-medium bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-indigo-500/40 transition cursor-pointer"
        >
          <Sparkles class="w-3.5 h-3.5 text-amber-400" />
          {{ migrating ? '迁移中...' : '从 NPM 全量导入' }}
        </button>
        <button
          @click="reloadNginx"
          :disabled="reloading"
          class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-medium bg-emerald-500/15 text-emerald-400 border border-emerald-500/25 hover:bg-emerald-500/25 transition cursor-pointer"
        >
          <RefreshCw class="w-3.5 h-3.5" :class="{ 'animate-spin': reloading }" /> 校验并重载 Nginx
        </button>
        <button
          v-if="subTab === 'proxies'"
          @click="openCreateProxy"
          class="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-medium text-white bg-indigo-600 hover:bg-indigo-500 transition cursor-pointer"
        >
          <Plus class="w-3.5 h-3.5" /> 新增代理主机
        </button>
      </div>
    </div>

    <!-- Feedback banners -->
    <div v-if="busyMsg" class="flex items-center justify-between gap-2 px-4 py-2.5 rounded-xl text-xs bg-emerald-500/10 border border-emerald-500/25 text-emerald-400">
      <div class="flex items-center gap-2 min-w-0">
        <CheckCircle2 class="w-4 h-4 shrink-0" /> <span>{{ busyMsg }}</span>
      </div>
      <button @click="busyMsg = ''" class="p-0.5 rounded hover:bg-emerald-500/20 cursor-pointer shrink-0"><X class="w-3.5 h-3.5" /></button>
    </div>
    <div v-if="errMsg" class="flex items-start justify-between gap-2 px-4 py-3 rounded-xl text-xs bg-rose-500/10 border border-rose-500/25 text-rose-400 whitespace-pre-wrap">
      <div class="flex items-start gap-2 min-w-0">
        <AlertCircle class="w-4 h-4 shrink-0 mt-0.5" /> <span>{{ errMsg }}</span>
      </div>
      <button @click="errMsg = ''" class="p-0.5 rounded hover:bg-rose-500/20 cursor-pointer shrink-0"><X class="w-3.5 h-3.5" /></button>
    </div>

    <!-- TAB 1: PROXY HOSTS -->
    <div v-if="subTab === 'proxies'" class="space-y-4">
      <div class="bento-card overflow-hidden">
        <!-- Quick Search & Status Filter Bar -->
        <div class="p-3.5 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-2.5 text-xs">
          <div class="relative flex-1 min-w-[200px] max-w-md">
            <Search class="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              v-model="proxySearch"
              aria-label="搜索代理主机" placeholder="搜索域名、别名、分组或转发目标"
              class="w-full pl-8 pr-7 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"
            />
            <button
              v-if="proxySearch"
              @click="proxySearch = ''"
              class="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
              title="清除搜索"
            >
              <X class="w-3.5 h-3.5" />
            </button>
          </div>
          <div class="flex flex-wrap items-center gap-1.5">
            <button
              v-for="opt in [
                { key: 'all', label: '全部' },
                { key: 'enabled', label: '已启用' },
                { key: 'disabled', label: '已停用' },
                { key: 'tunnel', label: 'FRP/隧道' },
                { key: 'no_ssl', label: '仅 HTTP' },
              ] as const"
              :key="opt.key"
              @click="proxyFilter = opt.key"
              class="px-2.5 py-1 rounded-lg border transition cursor-pointer"
              :class="proxyFilter === opt.key
                ? 'bg-indigo-600 text-white border-indigo-500 font-medium'
                : 'bg-[var(--bg-elevated)] border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'"
            >
              {{ opt.label }}
            </button>
            <span class="mono-num text-[11px] text-[var(--text-muted)] ml-1">
              {{ filteredProxyHosts.length }} / {{ proxyHosts.length }}
            </span>
          </div>
        </div>
        <div class="proxy-list">
          <table class="w-full text-left text-xs">
            <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
              <tr>
                <th class="py-3 px-4 font-medium">域名 / 别名 / 转发目标</th>
                <th class="py-3 px-4 font-medium">SSL 与特性</th>
                <th class="py-3 px-4 font-medium text-right">请求数</th>
                <th class="py-3 px-4 font-medium text-right">流量</th>
                <th class="py-3 px-4 font-medium text-right">均耗时</th>
                <th class="py-3 px-4 font-medium w-32">状态分布</th>
                <th class="py-3 px-4 font-medium text-right">操作</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[var(--border-subtle)]">
              <tr
                v-for="p in filteredProxyHosts"
                :key="p.id"
                @click="openDetail(p.domain_names[0])"
                class="proxy-row hover:bg-[var(--bg-elevated)]/50 cursor-pointer transition"
              >
                <td class="py-3.5 px-4">
                  <div class="flex flex-wrap items-center gap-1.5">
                    <button class="font-semibold text-left hover:underline" @click.stop="openDetail(p.domain_names[0])">
                      <span class="inline-block size-2 rounded-full mr-1.5" :class="p.enabled ? 'bg-emerald-500' : 'bg-zinc-500'"></span>{{ (p.domain_names || []).join(', ') }}
                    </button>
                    <a
                      v-if="p.domain_names?.[0] && !p.domain_names[0].includes('*')"
                      :href="`${p.certificate_id && certMap[p.certificate_id] ? 'https' : 'http'}://${p.domain_names[0]}`"
                      target="_blank"
                      rel="noopener noreferrer"
                      @click.stop
                      class="p-0.5 rounded text-[var(--text-muted)] hover:text-indigo-400 transition"
                      title="新标签页访问站点"
                    >
                      <ExternalLink class="w-3 h-3" />
                    </a>
                    <span v-if="p.link_type === 'frp'" class="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-400 text-[10px]">FRP穿透</span>
                    <span v-else-if="p.link_type === 'tunnel'" class="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-400 text-[10px]">隧道</span>
                    <span v-if="p.alias" class="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-400 text-[10px]">{{ p.alias }}</span>
                    <span v-if="p.group_tag" class="px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--text-muted)] text-[10px]">{{ p.group_tag }}</span>
                  </div>
                  <div class="mt-1 mono-num text-[11px] text-[var(--text-muted)]">
                    → {{ p.forward_scheme }}://{{ p.forward_host?.includes(':') && !p.forward_host.startsWith('[') ? '[' + p.forward_host + ']' : p.forward_host }}:{{ p.forward_port }}
                  </div>
                </td>
                <td class="py-3.5 px-4">
                  <div class="flex flex-wrap items-center gap-1">
                    <span v-if="p.certificate_id && certMap[p.certificate_id]" class="inline-flex items-center gap-0.5 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/25 text-[10px]">
                      <Lock class="w-2.5 h-2.5" /> HTTPS
                    </span>
                    <span v-else class="px-2 py-0.5 rounded-full bg-zinc-500/15 text-zinc-400 text-[10px]">仅 HTTP</span>
                    <span v-if="p.websocket" class="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-violet-500/15 text-violet-400 text-[10px]">
                      <Zap class="w-2.5 h-2.5" /> WS
                    </span>
                    <span v-if="p.http2_support" class="px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-400 text-[10px]">H2</span>
                    <span v-if="p.advanced_config" class="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-400 text-[10px]">自定义指令</span>
                  </div>
                </td>
                <td class="py-3.5 px-4 text-right mono-num font-medium"><span class="metric-label">请求数</span>{{ formatNum(p.pv) }}</td>
                <td class="py-3.5 px-4 text-right mono-num"><span class="metric-label">流量</span>{{ formatBytes(p.bytes_sent) }}</td>
                <td class="py-3.5 px-4 text-right mono-num"><span class="metric-label">均耗时</span>{{ p.avg_ms }} ms</td>
                <td class="py-3.5 px-4">
                  <div class="h-1.5 rounded-full overflow-hidden flex bg-zinc-800/40">
                    <div class="bg-emerald-500" :style="{ width: `${(p.s2xx / Math.max(p.pv, 1)) * 100}%` }"></div>
                    <div class="bg-blue-500" :style="{ width: `${(p.s3xx / Math.max(p.pv, 1)) * 100}%` }"></div>
                    <div class="bg-amber-500" :style="{ width: `${(p.s4xx / Math.max(p.pv, 1)) * 100}%` }"></div>
                    <div class="bg-rose-500" :style="{ width: `${(p.s5xx / Math.max(p.pv, 1)) * 100}%` }"></div>
                  </div>
                </td>
                <td class="py-3.5 px-4 text-right" @click.stop>
                  <div class="inline-flex items-center gap-1">
                    <button
                      @click="toggleProxy(p)"
                      class="px-2 py-1 rounded-lg text-[11px] border cursor-pointer"
                      :class="p.enabled ? 'border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/10' : 'border-zinc-500/30 text-zinc-400 hover:bg-zinc-500/10'"
                    >
                      {{ p.enabled ? '已启用' : '已停用' }}
                    </button>
                    <button @click="openPreview(p.id)" class="p-1.5 rounded-lg hover:bg-[var(--bg-elevated)] text-[var(--text-secondary)] cursor-pointer" title="预览 Nginx 配置">
                      <Eye class="w-3.5 h-3.5" />
                    </button>
                    <button @click="openEditProxy(p)" class="p-1.5 rounded-lg hover:bg-[var(--bg-elevated)] text-[var(--text-secondary)] cursor-pointer" title="编辑反代配置">
                      <Edit3 class="w-3.5 h-3.5" />
                    </button>
                    <button @click="deleteProxy(p.id)" class="p-1.5 rounded-lg hover:bg-rose-500/15 text-rose-400 cursor-pointer" title="删除">
                      <Trash2 class="w-3.5 h-3.5" />
                    </button>
                  </div>
                </td>
              </tr>
              <tr v-if="!filteredProxyHosts.length">
                <td colspan="7" class="py-12 text-center text-[var(--text-muted)]">
                  {{ proxyHosts.length ? '未匹配到符合条件的代理主机' : '暂无代理主机，可点击「从 NPM 全量导入」或「新增代理主机」' }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-if="discoveredDomains.length" class="bento-card p-4 border-amber-500/25 bg-amber-500/5 text-xs">
        <span class="font-medium text-amber-400">日志中发现未绑定反代的域名：</span>
        <span class="mono-num text-[var(--text-secondary)] ml-2 [overflow-wrap:anywhere]">{{ discoveredDomains.map((d) => d.host).join(', ') }}</span>
      </div>
    </div>

    <!-- TAB 2: SSL CERTIFICATES -->
    <div v-else-if="subTab === 'certs'" class="space-y-4">
      <div class="bento-card p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs bg-emerald-500/5 border-emerald-500/20">
        <div class="flex items-center gap-2 text-emerald-400">
          <CheckCircle2 class="w-4 h-4 shrink-0" />
          <span>内置自动续期调度器已开启（每 12 小时自动检查，支持 Cloudflare DNS-01 泛域名与 HTTP-01，续期后自动重载 Nginx）</span>
        </div>
        <span class="mono-num text-[var(--text-muted)]">
          {{ certLastRenew ? `上次检查: ${formatFullTime(certLastRenew)}` : '等待首次周期检查或手动触发' }}
        </span>
      </div>
      <div class="flex flex-wrap justify-end gap-2">
        <button @click="renewCerts" class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs bg-[var(--bg-surface)] border border-[var(--border-subtle)] cursor-pointer">
          <RefreshCw class="w-3.5 h-3.5" /> 一键续期全部证书
        </button>
        <button @click="showCustomCertModal = true" class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs bg-[var(--bg-surface)] border border-[var(--border-subtle)] cursor-pointer">
          <Upload class="w-3.5 h-3.5" /> 上传自定义证书
        </button>
        <button @click="showLEModal = true" class="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs text-white bg-indigo-600 hover:bg-indigo-500 cursor-pointer">
          <Lock class="w-3.5 h-3.5" /> 申请 Let's Encrypt 证书
        </button>
      </div>

      <div class="cert-list bento-card overflow-hidden">
        <table class="w-full text-left text-xs">
          <thead class="border-b border-[var(--border-subtle)] text-[var(--text-muted)] bg-[var(--bg-elevated)]/40">
            <tr>
              <th class="py-3 px-4 font-medium">证书名称与覆盖域名</th>
              <th class="py-3 px-4 font-medium">来源</th>
              <th class="py-3 px-4 font-medium">有效期剩余</th>
              <th class="py-3 px-4 font-medium text-right">操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--border-subtle)]">
            <tr v-for="c in certs" :key="c.id" class="cert-row hover:bg-[var(--bg-elevated)]/40">
              <td class="py-3.5 px-4">
                <div class="font-semibold">{{ c.name }}</div>
                <div class="mono-num text-[11px] text-[var(--text-muted)] mt-0.5">{{ (c.domains || []).join(', ') }}</div>
              </td>
              <td class="py-3.5 px-4">
                <span class="px-2 py-0.5 rounded-full text-[11px] bg-indigo-500/15 text-indigo-400">{{ c.provider }}</span>
              </td>
              <td class="py-3.5 px-4 mono-num">
                <span
                  class="px-2 py-0.5 rounded-full text-[11px] border"
                  :class="daysLeft(c.expires_at) > 15 ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/25' : 'bg-rose-500/15 text-rose-400 border-rose-500/25'"
                >
                  {{ certificateExpiry(c.expires_at) }}
                </span>
              </td>
              <td class="py-3.5 px-4 text-right">
                <button :title="'删除证书 ' + c.name" @click="deleteCert(c.id)" class="p-1.5 rounded-lg hover:bg-rose-500/15 text-rose-400 cursor-pointer"><Trash2 class="w-3.5 h-3.5" /></button>
              </td>
            </tr>
            <tr v-if="!certs.length"><td colspan="4" class="text-center py-10 text-[var(--text-muted)]">暂无证书</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- TAB 3: REDIRECTIONS & ACCESS LISTS -->
    <div v-else class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <!-- Redirections -->
      <div class="bento-card p-5 space-y-3">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-semibold">域名重定向 (301/302)</h3>
          <button @click="showRedirModal = true" class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs bg-indigo-600 text-white cursor-pointer">
            <Plus class="w-3.5 h-3.5" /> 新增重定向
          </button>
        </div>
        <div class="space-y-2 text-xs">
          <div v-for="r in redirs" :key="r.id" class="flex items-center justify-between p-3 rounded-xl bg-[var(--bg-elevated)]/60">
            <div>
              <div class="font-medium">{{ (r.domain_names || []).join(', ') }}</div>
              <div class="mono-num text-[11px] text-[var(--text-muted)]">{{ r.http_code }} → {{ r.forward_scheme }}://{{ r.forward_domain }}</div>
            </div>
            <button @click="deleteRedir(r.id)" class="p-1.5 rounded-lg hover:bg-rose-500/15 text-rose-400 cursor-pointer"><Trash2 class="w-3.5 h-3.5" /></button>
          </div>
          <div v-if="!redirs.length" class="text-center py-8 text-[var(--text-muted)]">暂无重定向规则</div>
        </div>
      </div>

      <!-- Access Lists -->
      <div class="bento-card p-5 space-y-3">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-semibold flex items-center gap-1.5"><Shield class="w-4 h-4 text-emerald-400" /> 访问控制列表 (IP 白名单 / Basic Auth)</h3>
          <button @click="showALModal = true" class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs bg-indigo-600 text-white cursor-pointer">
            <Plus class="w-3.5 h-3.5" /> 新增列表
          </button>
        </div>
        <div class="space-y-2 text-xs">
          <div v-for="a in accessLists" :key="a.id" class="flex items-center justify-between p-3 rounded-xl bg-[var(--bg-elevated)]/60">
            <div>
              <div class="font-medium">{{ a.name }}</div>
              <div class="mono-num text-[11px] text-[var(--text-muted)]">
                Allow: {{ a.allow_ips || '不限' }} · BasicAuth: {{ a.basic_auth_users?.length || 0 }} 人
              </div>
            </div>
            <button @click="deleteAccessList(a.id)" class="p-1.5 rounded-lg hover:bg-rose-500/15 text-rose-400 cursor-pointer"><Trash2 class="w-3.5 h-3.5" /></button>
          </div>
          <div v-if="!accessLists.length" class="text-center py-8 text-[var(--text-muted)]">暂无访问控制列表</div>
        </div>
      </div>

      <!-- Dead Hosts (404) -->
      <div class="bento-card p-5 space-y-3">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-semibold">404 占位主机 (Dead Hosts)</h3>
          <button @click="showDeadModal = true" class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs bg-indigo-600 text-white cursor-pointer">
            <Plus class="w-3.5 h-3.5" /> 新增 404 主机
          </button>
        </div>
        <div class="space-y-2 text-xs">
          <div v-for="dh in deadHosts" :key="dh.id" class="flex items-center justify-between p-3 rounded-xl bg-[var(--bg-elevated)]/60">
            <div>
              <div class="font-medium">{{ (dh.domain_names || []).join(', ') }}</div>
              <div class="mono-num text-[11px] text-[var(--text-muted)]">固定返回 404 · {{ dh.certificate_id ? 'HTTPS' : 'HTTP' }}</div>
            </div>
            <button @click="deleteDeadHost(dh.id)" class="p-1.5 rounded-lg hover:bg-rose-500/15 text-rose-400 cursor-pointer"><Trash2 class="w-3.5 h-3.5" /></button>
          </div>
          <div v-if="!deadHosts.length" class="text-center py-6 text-[var(--text-muted)]">暂无 404 占位主机</div>
        </div>
      </div>

      <!-- TCP/UDP Streams -->
      <div class="bento-card p-5 space-y-3">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-semibold flex items-center gap-1.5"><Network class="w-4 h-4 text-blue-400" /> TCP / UDP 端口转发 (Streams)</h3>
          <button @click="showStreamModal = true" class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs bg-indigo-600 text-white cursor-pointer">
            <Plus class="w-3.5 h-3.5" /> 新增转发
          </button>
        </div>
        <div class="space-y-2 text-xs">
          <div v-for="st in streams" :key="st.id" class="flex items-center justify-between p-3 rounded-xl bg-[var(--bg-elevated)]/60">
            <div>
              <div class="mono-num font-medium">:{{ st.incoming_port }} → {{ st.forwarding_host }}:{{ st.forwarding_port }}</div>
              <div class="text-[11px] text-[var(--text-muted)]">
                {{ st.tcp_forwarding ? 'TCP ' : '' }}{{ st.udp_forwarding ? 'UDP' : '' }} {{ st.remark ? '· ' + st.remark : '' }}
              </div>
            </div>
            <button @click="deleteStream(st.id)" class="p-1.5 rounded-lg hover:bg-rose-500/15 text-rose-400 cursor-pointer"><Trash2 class="w-3.5 h-3.5" /></button>
          </div>
          <div v-if="!streams.length" class="text-center py-6 text-[var(--text-muted)]">暂无端口转发规则</div>
        </div>
      </div>
    </div>

    <!-- MODALS -->
    <Teleport to="body">
      <!-- Proxy Host Modal -->
      <div v-if="showProxyModal" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showProxyModal = false"></div>
        <div class="relative z-10 w-full max-w-2xl max-h-[90vh] overflow-y-auto bento-card p-6 space-y-4">
          <h3 class="text-sm font-semibold">{{ proxyForm.id ? '编辑代理主机' : '新增代理主机' }}</h3>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div class="sm:col-span-2">
              <label class="block text-[var(--text-secondary)] mb-1">域名（多个用逗号分隔）</label>
              <input v-model="proxyForm.domains_text" placeholder="输入站点域名" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">业务别名</label>
              <input v-model="proxyForm.alias" placeholder="如：Emby 媒体库" class="w-full px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">最大上传体积 (client_max_body_size)</label>
              <input v-model="proxyForm.client_max_body" placeholder="100m 或 0 (不限)" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            </div>
            <div class="sm:col-span-2 grid grid-cols-12 gap-2">
              <div class="col-span-3">
                <label class="block text-[var(--text-secondary)] mb-1">协议</label>
                <select v-model="proxyForm.forward_scheme" class="w-full px-2.5 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
                  <option value="http">http</option>
                  <option value="https">https</option>
                </select>
              </div>
              <div class="col-span-6">
                <label class="block text-[var(--text-secondary)] mb-1">转发主机 / IP</label>
                <input v-model="proxyForm.forward_host" placeholder="127.0.0.1" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
              </div>
              <div class="col-span-3">
                <label class="block text-[var(--text-secondary)] mb-1">端口</label>
                <input v-model="proxyForm.forward_port" type="number" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
              </div>
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">绑定 SSL 证书</label>
              <select v-model="proxyForm.certificate_id" class="w-full px-2.5 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
                <option :value="0">不使用 SSL（仅 HTTP）</option>
                <option v-for="c in certs" :key="c.id" :value="c.id">{{ c.name }}</option>
              </select>
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">访问控制列表</label>
              <select v-model="proxyForm.access_list_id" class="w-full px-2.5 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
                <option :value="0">公开访问（无限制）</option>
                <option v-for="a in accessLists" :key="a.id" :value="a.id">{{ a.name }}</option>
              </select>
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">链路类型</label>
              <select v-model="proxyForm.link_type" class="w-full px-2.5 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
                <option value="local">本机服务</option>
                <option value="frp">FRP 内网穿透</option>
                <option value="tunnel">SSH / 临时隧道</option>
              </select>
            </div>
            <div>
              <label class="block text-[var(--text-secondary)] mb-1">回源超时 (秒) / 最大上传</label>
              <div class="grid grid-cols-2 gap-2">
                <input v-model="proxyForm.proxy_timeout" type="number" min="10" placeholder="60" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
                <input v-model="proxyForm.client_max_body" placeholder="100m / 0" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
              </div>
            </div>
            <div class="sm:col-span-2 flex flex-wrap gap-4 py-1">
              <label class="inline-flex items-center gap-1.5 cursor-pointer"><input v-model="proxyForm.ssl_forced" type="checkbox" class="accent-indigo-500" /> 强制 HTTPS</label>
              <label class="inline-flex items-center gap-1.5 cursor-pointer"><input v-model="proxyForm.http2_support" type="checkbox" class="accent-indigo-500" /> HTTP/2</label>
              <label class="inline-flex items-center gap-1.5 cursor-pointer"><input v-model="proxyForm.websocket" type="checkbox" class="accent-indigo-500" /> WebSocket</label>
              <label class="inline-flex items-center gap-1.5 cursor-pointer"><input v-model="proxyForm.caching_enabled" type="checkbox" class="accent-indigo-500" /> 静态资源缓存</label>
              <label class="inline-flex items-center gap-1.5 cursor-pointer"><input v-model="proxyForm.hsts_enabled" type="checkbox" class="accent-indigo-500" /> HSTS</label>
              <label class="inline-flex items-center gap-1.5 cursor-pointer"><input v-model="proxyForm.block_exploits" type="checkbox" class="accent-indigo-500" /> 拦截常见漏洞</label>
              <label class="inline-flex items-center gap-1.5 cursor-pointer"><input v-model="proxyForm.enabled" type="checkbox" class="accent-indigo-500" /> 启用站点</label>
            </div>

            <!-- Custom Locations -->
            <div class="sm:col-span-2 space-y-2 pt-1 border-t border-[var(--border-subtle)]">
              <div class="flex items-center justify-between">
                <span class="font-medium text-[var(--text-secondary)]">自定义路径转发 (Custom Locations)</span>
                <button type="button" @click="addCustomLocation" class="text-indigo-400 hover:underline cursor-pointer">+ 添加路径</button>
              </div>
              <div v-for="(loc, idx) in proxyForm.custom_locations" :key="idx" class="p-2.5 rounded-lg bg-[var(--bg-elevated)]/70 grid grid-cols-12 gap-2 items-center">
                <input v-model="loc.path" placeholder="/api" class="col-span-3 mono-num px-2 py-1.5 rounded bg-[var(--bg-surface)] border border-[var(--border-subtle)]" />
                <select v-model="loc.forward_scheme" class="col-span-2 px-1.5 py-1.5 rounded bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
                  <option value="http">http</option>
                  <option value="https">https</option>
                </select>
                <input v-model="loc.forward_host" placeholder="127.0.0.1" class="col-span-4 mono-num px-2 py-1.5 rounded bg-[var(--bg-surface)] border border-[var(--border-subtle)]" />
                <input v-model="loc.forward_port" type="number" placeholder="8080" class="col-span-2 mono-num px-2 py-1.5 rounded bg-[var(--bg-surface)] border border-[var(--border-subtle)]" />
                <button type="button" @click="proxyForm.custom_locations.splice(idx, 1)" class="col-span-1 text-rose-400 hover:text-rose-300 cursor-pointer">×</button>
              </div>
            </div>
            <div class="sm:col-span-2">
              <label class="block text-[var(--text-secondary)] mb-1">高级自定义 Nginx 配置（插入 server {} 内）</label>
              <textarea v-model="proxyForm.advanced_config" rows="4" placeholder="proxy_read_timeout 3600s;" class="w-full mono-num p-3 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"></textarea>
            </div>
          </div>
          <div class="flex justify-end gap-2 pt-2">
            <button @click="showProxyModal = false" class="px-3.5 py-2 rounded-lg text-xs bg-[var(--bg-elevated)] cursor-pointer">取消</button>
            <button @click="saveProxy" class="px-4 py-2 rounded-lg text-xs bg-indigo-600 text-white hover:bg-indigo-500 cursor-pointer">保存并热重载 Nginx</button>
          </div>
        </div>
      </div>

      <!-- Let's Encrypt Modal (HTTP-01 + Cloudflare DNS-01) -->
      <div v-if="showLEModal" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showLEModal = false"></div>
        <div class="relative z-10 w-full max-w-md bento-card p-6 space-y-4 text-xs">
          <h3 class="text-sm font-semibold">申请 Let's Encrypt 免费证书（自动续期）</h3>
          <div class="flex gap-2">
            <button type="button" @click="leForm.challenge = 'http-01'" class="flex-1 py-1.5 rounded-lg border cursor-pointer" :class="leForm.challenge === 'http-01' ? 'bg-indigo-600 text-white border-indigo-500' : 'bg-[var(--bg-elevated)] border-[var(--border-subtle)]'">HTTP-01 (单域名)</button>
            <button type="button" @click="leForm.challenge = 'dns-cloudflare'" class="flex-1 py-1.5 rounded-lg border cursor-pointer" :class="leForm.challenge === 'dns-cloudflare' ? 'bg-indigo-600 text-white border-indigo-500' : 'bg-[var(--bg-elevated)] border-[var(--border-subtle)]'">Cloudflare DNS-01 (支持泛域名)</button>
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">域名（多个用逗号分隔，DNS-01 支持通配符）</label>
            <input v-model="leForm.domains_text" placeholder="输入要申请证书的域名" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div>
            <label class="block text-[var(--text-secondary)] mb-1">通知邮箱</label>
            <input v-model="leForm.email" placeholder="输入通知邮箱" class="w-full px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div v-if="leForm.challenge === 'dns-cloudflare'">
            <label class="block text-[var(--text-secondary)] mb-1">Cloudflare API Token（Zone:DNS:Edit 权限）</label>
            <input v-model="leForm.cf_token" type="password" placeholder="粘贴 Cloudflare API Token" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div class="flex justify-end gap-2">
            <button @click="showLEModal = false" class="px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] cursor-pointer">取消</button>
            <button @click="requestLE" class="px-4 py-2 rounded-lg bg-indigo-600 text-white cursor-pointer">立即申请</button>
          </div>
        </div>
      </div>

      <!-- Preview Nginx Config Modal -->
      <div v-if="showPreviewModal" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showPreviewModal = false"></div>
        <div class="relative z-10 w-full max-w-2xl bento-card p-6 space-y-3">
          <div class="flex items-center justify-between">
            <h3 class="text-sm font-semibold">生成的 Nginx 站点配置预览</h3>
            <button @click="showPreviewModal = false" class="px-3 py-1 rounded-lg text-xs bg-[var(--bg-elevated)] cursor-pointer">关闭</button>
          </div>
          <pre class="mono-num text-xs p-4 rounded-xl bg-black/85 text-emerald-300 max-h-[65vh] overflow-auto leading-relaxed">{{ previewConfig }}</pre>
        </div>
      </div>

      <!-- Dead Host Modal -->
      <div v-if="showDeadModal" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showDeadModal = false"></div>
        <div class="relative z-10 w-full max-w-md bento-card p-6 space-y-3 text-xs">
          <h3 class="text-sm font-semibold">新增 404 占位主机</h3>
          <input v-model="deadForm.domains_text" placeholder="输入域名" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          <select v-model="deadForm.certificate_id" class="w-full px-2.5 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
            <option :value="0">仅 HTTP</option>
            <option v-for="c in certs" :key="c.id" :value="c.id">{{ c.name }}</option>
          </select>
          <div class="flex justify-end gap-2">
            <button @click="showDeadModal = false" class="px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] cursor-pointer">取消</button>
            <button @click="createDeadHost" class="px-4 py-2 rounded-lg bg-indigo-600 text-white cursor-pointer">保存并重载</button>
          </div>
        </div>
      </div>

      <!-- Stream Host Modal -->
      <div v-if="showStreamModal" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showStreamModal = false"></div>
        <div class="relative z-10 w-full max-w-md bento-card p-6 space-y-3 text-xs">
          <h3 class="text-sm font-semibold">新增 TCP / UDP 端口转发</h3>
          <div class="grid grid-cols-3 gap-2">
            <input v-model="streamForm.incoming_port" type="number" placeholder="入站端口" class="mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            <input v-model="streamForm.forwarding_host" placeholder="目标 IP" class="mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            <input v-model="streamForm.forwarding_port" type="number" placeholder="目标端口" class="mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <input v-model="streamForm.remark" placeholder="备注（如：MySQL / Minecraft）" class="w-full px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          <div class="flex gap-4">
            <label class="inline-flex items-center gap-1.5"><input v-model="streamForm.tcp_forwarding" type="checkbox" class="accent-indigo-500" /> TCP</label>
            <label class="inline-flex items-center gap-1.5"><input v-model="streamForm.udp_forwarding" type="checkbox" class="accent-indigo-500" /> UDP</label>
          </div>
          <div class="flex justify-end gap-2">
            <button @click="showStreamModal = false" class="px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] cursor-pointer">取消</button>
            <button @click="createStream" class="px-4 py-2 rounded-lg bg-indigo-600 text-white cursor-pointer">保存并重载</button>
          </div>
        </div>
      </div>

      <!-- Custom Cert Modal -->
      <div v-if="showCustomCertModal" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showCustomCertModal = false"></div>
        <div class="relative z-10 w-full max-w-lg bento-card p-6 space-y-3 text-xs">
          <h3 class="text-sm font-semibold">上传自定义 SSL 证书 (PEM)</h3>
          <input v-model="customCertForm.name" placeholder="证书备注名（可选）" class="w-full px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          <textarea v-model="customCertForm.cert_pem" rows="4" placeholder="-----BEGIN CERTIFICATE-----" class="w-full mono-num p-2.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"></textarea>
          <textarea v-model="customCertForm.key_pem" rows="4" placeholder="-----BEGIN PRIVATE KEY-----" class="w-full mono-num p-2.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"></textarea>
          <div class="flex justify-end gap-2">
            <button @click="showCustomCertModal = false" class="px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] cursor-pointer">取消</button>
            <button @click="uploadCustomCert" class="px-4 py-2 rounded-lg bg-indigo-600 text-white cursor-pointer">导入证书</button>
          </div>
        </div>
      </div>

      <!-- Redir Modal -->
      <div v-if="showRedirModal" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showRedirModal = false"></div>
        <div class="relative z-10 w-full max-w-md bento-card p-6 space-y-3 text-xs">
          <h3 class="text-sm font-semibold">新增域名重定向</h3>
          <input v-model="redirForm.domains_text" placeholder="输入源域名" class="w-full mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          <div class="grid grid-cols-3 gap-2">
            <select v-model="redirForm.forward_scheme" class="px-2 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <option value="https">https</option>
              <option value="http">http</option>
            </select>
            <input v-model="redirForm.forward_domain" placeholder="目标域名" class="col-span-2 mono-num px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div class="flex items-center gap-4">
            <select v-model="redirForm.http_code" class="px-2 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
              <option :value="301">301 永久</option>
              <option :value="302">302 临时</option>
            </select>
            <label class="inline-flex items-center gap-1.5"><input v-model="redirForm.preserve_path" type="checkbox" class="accent-indigo-500" /> 保留路径</label>
          </div>
          <div class="flex justify-end gap-2">
            <button @click="showRedirModal = false" class="px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] cursor-pointer">取消</button>
            <button @click="createRedir" class="px-4 py-2 rounded-lg bg-indigo-600 text-white cursor-pointer">保存并重载</button>
          </div>
        </div>
      </div>

      <!-- Access List Modal -->
      <div v-if="showALModal" class="fixed inset-0 z-50 flex items-center justify-center p-4">
        <div class="fixed inset-0 bg-black/60 backdrop-blur-xs" @click="showALModal = false"></div>
        <div class="relative z-10 w-full max-w-md bento-card p-6 space-y-3 text-xs">
          <h3 class="text-sm font-semibold">新增访问控制列表</h3>
          <input v-model="alForm.name" placeholder="列表名称（如：仅内网允许）" class="w-full px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          <textarea v-model="alForm.allow_ips" rows="2" placeholder="允许 IP/CIDR（每行一个，留空不限）" class="w-full mono-num p-2.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"></textarea>
          <div class="grid grid-cols-2 gap-2">
            <input v-model="alForm.auth_user" placeholder="BasicAuth 用户名(可选)" class="px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
            <input v-model="alForm.auth_pass" type="password" placeholder="BasicAuth 密码(可选)" class="px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)]" />
          </div>
          <div class="flex justify-end gap-2">
            <button @click="showALModal = false" class="px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] cursor-pointer">取消</button>
            <button @click="createAccessList" class="px-4 py-2 rounded-lg bg-indigo-600 text-white cursor-pointer">创建</button>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.proxy-list, .cert-list { container-type: inline-size; }
.proxy-row td:first-child, .cert-row td:first-child { overflow-wrap: anywhere; }
.proxy-row td:last-child, .cert-row td:not(:first-child), .proxy-list th { white-space: nowrap; }
.metric-label { display: none; }

@container (max-width: 960px) {
  .proxy-list :is(table, tbody, tr, td) { display: block; }
  .proxy-list thead { display: none; }
  .proxy-list .proxy-row {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0.625rem;
    padding: 0.875rem;
  }
  .proxy-row td { padding: 0; min-width: 0; }
  .proxy-row td:not(.mono-num) { grid-column: 1 / -1; }
  .proxy-row td.mono-num { text-align: left; overflow-wrap: anywhere; }
  .metric-label { display: block; color: var(--text-muted); margin-bottom: 0.25rem; }
  .proxy-row td:last-child > div { display: flex; gap: 0.5rem; }
  .proxy-row td:last-child button { min-height: 2.25rem; min-width: 2.25rem; }
  .proxy-row td:last-child button:first-child { margin-right: auto; }
  .proxy-row td:last-child svg { margin: auto; }
  .proxy-list td[colspan] { padding: 2rem 1rem; line-height: 1.6; }
}

@container (max-width: 640px) {
  .cert-list :is(table, tbody, tr, td) { display: block; }
  .cert-list thead { display: none; }
  .cert-list .cert-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto auto;
    align-items: center;
    gap: 0.5rem;
    padding: 0.875rem;
  }
  .cert-row td:first-child { grid-column: 1 / -1; }
  .cert-row td { padding: 0; }
  .cert-row td:nth-child(2) { white-space: normal; overflow-wrap: anywhere; }
  .cert-row button { padding: 0.7rem; }
}
</style>
