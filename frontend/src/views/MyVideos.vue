<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'

const router = useRouter()

const email = ref<string | null>(null)

onMounted(async () => {
  const response = await fetch('/api/auth/session')
  if (response.status === 401) {
    await router.replace('/login')
    return
  }
  email.value = (await response.json()).email
})

async function signOut() {
  await fetch('/api/auth/session', { method: 'DELETE' })
  await router.push('/login')
}
</script>

<template>
  <h1>My videos</h1>
  <template v-if="email">
    <p>Signed in as {{ email }}.</p>
    <button type="button" @click="signOut">Sign out</button>
  </template>
</template>
