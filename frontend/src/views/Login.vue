<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'

const router = useRouter()

const email = ref('')
const code = ref('')
const step = ref<'email' | 'code'>('email')
const sending = ref(false)
const error = ref('')

async function post(path: string, body: object) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (response.ok) return null
  const refusal = await response.json().catch(() => null)
  return refusal?.message ?? `Something went wrong (${response.status}).`
}

async function askCode() {
  sending.value = true
  error.value = ''
  const refused = await post('/api/auth/code', { email: email.value })
  sending.value = false
  if (refused) error.value = refused
  else step.value = 'code'
}

async function signIn() {
  sending.value = true
  error.value = ''
  const refused = await post('/api/auth/session', { email: email.value, code: code.value })
  sending.value = false
  if (refused) error.value = refused
  else await router.push('/my-videos')
}

function useAnotherEmail() {
  step.value = 'email'
  code.value = ''
  error.value = ''
}
</script>

<template>
  <h1>Sign in</h1>

  <form v-if="step === 'email'" @submit.prevent="askCode">
    <label>
      Email
      <input v-model="email" type="email" autocomplete="email" required />
    </label>
    <button type="submit" :disabled="sending">Send me a code</button>
  </form>

  <form v-else @submit.prevent="signIn">
    <p>We sent a 6-digit code to {{ email }}. It works for 10 minutes.</p>
    <label>
      Code
      <input
        v-model="code"
        inputmode="numeric"
        autocomplete="one-time-code"
        pattern="[0-9]{6}"
        maxlength="6"
        required
      />
    </label>
    <button type="submit" :disabled="sending">Sign in</button>
    <button type="button" @click="useAnotherEmail">Use another email</button>
  </form>

  <p v-if="error" role="alert">{{ error }}</p>
</template>
