import { onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { apiFetch, createRequestGuard, isAbortError } from './api'

// Keep the last good response only while the filters still describe that response.
export function useSnapshot<T>(url: () => string, tick: () => number, valid: (data: T) => boolean) {
  const data = shallowRef<T | null>(null)
  const pending = ref(false)
  const failed = ref(false)
  const updated = ref('')
  const requests = createRequestGuard()

  async function reload() {
    const { signal, isCurrent } = requests.next()
    pending.value = true
    try {
      const result = await apiFetch<T>(url(), { signal })
      if (!isCurrent()) return
      if (!valid(result)) throw new Error('响应格式异常')
      data.value = result
      updated.value = new Date().toLocaleTimeString('zh-CN', { hour12: false })
      failed.value = false
    } catch (e) {
      if (isCurrent() && !isAbortError(e)) failed.value = true
    } finally {
      if (isCurrent()) pending.value = false
    }
  }

  watch(url, () => {
    data.value = null
    updated.value = ''
    failed.value = false
    void reload()
  }, { immediate: true })
  watch(tick, () => {
    if (!pending.value) void reload()
  })
  onBeforeUnmount(() => requests.cancel())
  return { data, pending, failed, updated, reload }
}
