<script setup lang="ts">
import { ref } from 'vue'
import { Activity, Eye, EyeOff, Lock, User, AlertCircle, ShieldCheck } from 'lucide-vue-next'
import { apiFetch } from '../lib/api'

const props = defineProps<{
  initialized: boolean
}>()

const emit = defineEmits<{
  (e: 'authenticated', user: any): void
}>()

const username = ref('admin')
const password = ref('')
const confirmPassword = ref('')
const remember = ref(true)
const showPass = ref(false)
const loading = ref(false)
const errorMsg = ref('')
const shake = ref(false)

function triggerError(msg: string) {
  errorMsg.value = msg
  shake.value = false
  requestAnimationFrame(() => {
    shake.value = true
  })
}

async function submit() {
  if (loading.value) return
  errorMsg.value = ''
  if (!username.value.trim() || !password.value) {
    triggerError('请输入用户名和密码')
    return
  }
  if (!props.initialized && password.value !== confirmPassword.value) {
    triggerError('两次输入的密码不一致')
    return
  }

  loading.value = true
  try {
    const endpoint = props.initialized ? '/api/auth/login' : '/api/auth/setup'
    const res = await apiFetch(endpoint, {
      method: 'POST',
      body: JSON.stringify({
        username: username.value.trim(),
        password: password.value,
        remember: remember.value,
      }),
    })
    emit('authenticated', res.user)
  } catch (e: any) {
    triggerError(e?.message || '操作失败，请重试')
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="relative min-h-screen flex items-center justify-center p-4 overflow-hidden bg-[var(--bg-canvas)]">
    <!-- Subtle ambient radial glow -->
    <div
      class="pointer-events-none absolute -top-40 left-1/2 -translate-x-1/2 w-[640px] h-[360px] rounded-full bg-indigo-500/15 blur-[120px]"
    ></div>
    <div
      class="pointer-events-none absolute -bottom-40 right-1/4 w-[420px] h-[280px] rounded-full bg-emerald-500/10 blur-[120px]"
    ></div>

    <div
      class="relative w-full max-w-md rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 backdrop-blur-xl p-5 sm:p-8 shadow-xl shadow-slate-900/10 dark:shadow-black/30"
      :class="{ 'animate-shake': shake }"
    >
      <div class="flex flex-col items-center text-center mb-7">
        <div
          class="w-12 h-12 rounded-2xl bg-gradient-to-br from-indigo-500 to-violet-600 flex items-center justify-center shadow-lg shadow-indigo-500/25 mb-4"
        >
          <Activity class="w-6 h-6 text-white" />
        </div>
        <h1 class="text-xl font-semibold tracking-tight">NginxPulse</h1>
        <p class="text-xs text-[var(--text-secondary)] mt-1.5">
          {{ initialized ? 'Nginx 日志分析与站点管理' : '首次启动向导 · 创建管理员账号' }}
        </p>
      </div>

      <form @submit.prevent="submit" class="space-y-4">
        <div>
          <label class="block text-sm font-medium text-[var(--text-secondary)] mb-1.5" for="username">管理员用户名</label>
          <div class="relative">
            <User class="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              id="username" name="username" autocapitalize="none" spellcheck="false"
              v-model="username"
              type="text"
              autocomplete="username"
              placeholder="admin"
              class="w-full pl-10 pr-3.5 py-2.5 text-base sm:text-sm rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:border-indigo-500 focus:outline-none transition"
            />
          </div>
        </div>

        <div>
          <label class="block text-sm font-medium text-[var(--text-secondary)] mb-1.5" for="password">密码</label>
          <div class="relative">
            <Lock class="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              id="password" name="password"
              v-model="password"
              :type="showPass ? 'text' : 'password'"
              :autocomplete="initialized ? 'current-password' : 'new-password'"
              placeholder="••••••••"
              class="w-full pl-10 pr-10 py-2.5 text-base sm:text-sm rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:border-indigo-500 focus:outline-none transition"
            />
            <button
              type="button"
              :aria-label="showPass ? '隐藏密码' : '显示密码'"
              :aria-pressed="showPass"
              @click="showPass = !showPass"
              class="absolute p-3 right-0 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            >
              <EyeOff v-if="showPass" class="w-4 h-4" />
              <Eye v-else class="w-4 h-4" />
            </button>
          </div>
        </div>

        <div v-if="!initialized">
          <label class="block text-sm font-medium text-[var(--text-secondary)] mb-1.5" for="confirm">确认密码</label>
          <div class="relative">
            <ShieldCheck class="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              id="confirm"
              v-model="confirmPassword"
              :type="showPass ? 'text' : 'password'"
              autocomplete="new-password"
              placeholder="再次输入密码"
              class="w-full pl-10 pr-3.5 py-2.5 text-base sm:text-sm rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:border-indigo-500 focus:outline-none transition"
            />
          </div>
        </div>

        <div v-if="initialized" class="flex items-center justify-between text-xs pt-0.5">
          <label class="inline-flex items-center gap-2 cursor-pointer text-[var(--text-secondary)] select-none">
            <input
              v-model="remember"
              type="checkbox"
              class="size-4 rounded border-[var(--border-subtle)] bg-[var(--bg-elevated)] accent-indigo-500"
            />
            记住登录状态（7 天）
          </label>
        </div>

        <div
          v-if="errorMsg" role="alert"
          class="flex items-center gap-2 p-3 rounded-xl bg-rose-500/10 border border-rose-500/25 text-rose-700 dark:text-rose-400 text-xs"
        >
          <AlertCircle class="w-4 h-4 shrink-0" />
          <span>{{ errorMsg }}</span>
        </div>

        <button
          type="submit"
          :disabled="loading"
          class="w-full py-2.5 px-4 rounded-xl text-sm font-medium text-white bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 transition shadow-lg shadow-indigo-500/20 cursor-pointer"
        >
          {{ loading ? '请稍候...' : initialized ? '登录控制台' : '完成初始化并进入' }}
        </button>
      </form>
    </div>
  </div>
</template>
