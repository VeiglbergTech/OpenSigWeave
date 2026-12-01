<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";

interface Signature {
  id: number;
  name: string;
  marker_code: string;
  is_active: boolean;
  versions: number;
  domain_id: number | null;
  domain_ids: number[];
}
interface Domain { id: number; domain_name: string; }
type Status = "all" | "active" | "inactive";

const signatures = ref<Signature[]>([]);
const domains = ref<Domain[]>([]);
const query = ref("");
const statusFilter = ref<Status>("all");
const busy = ref(false);
const ready = ref(false);
const error = ref("");
let activeController: AbortController | null = null;

const filtered = computed(() => {
  const q = query.value.trim().toLocaleLowerCase();
  return signatures.value.filter(signature => {
    if (statusFilter.value === "active" && !signature.is_active) return false;
    if (statusFilter.value === "inactive" && signature.is_active) return false;
    const ids = signature.domain_ids ?? (signature.domain_id === null ? [] : [signature.domain_id]);
    const domainNames = ids.map(id =>
      domains.value.find(domain => Number(domain.id) === Number(id))?.domain_name ?? ("Domain #" + id));
    const marker = formatMarker(signature);
    return !q || [signature.name, signature.marker_code, marker, ...domainNames]
      .join(" ").toLocaleLowerCase().includes(q);
  });
});

function formatMarker(signature: Signature): string {
  return "<---[" + signature.name + "]--[" + signature.marker_code + "]--->";
}

async function load(): Promise<void> {
  if (busy.value) return;
  busy.value = true;
  error.value = "";
  ready.value = false;
  const controller = new AbortController();
  activeController = controller;
  try {
    const [signaturesResponse, domainsResponse] = await Promise.all([
      fetch("/api/admin/signatures", { credentials: "same-origin", cache: "no-store", signal: controller.signal }),
      fetch("/domains/", { credentials: "same-origin", cache: "no-store", signal: controller.signal })
    ]);
    if (!signaturesResponse.ok || !domainsResponse.ok) {
      const status = !signaturesResponse.ok ? signaturesResponse.status : domainsResponse.status;
      throw new Error(status === 401 || status === 403 ?
        "Access denied. Log in as an administrator in the original application first." :
        "Catalog request failed (HTTP " + status + ").");
    }
    const [rows, scopes]: [unknown, unknown] = await Promise.all([
      signaturesResponse.json(), domainsResponse.json()
    ]);
    if (!Array.isArray(rows) || !Array.isArray(scopes)) throw new Error("Unexpected catalog response.");
    if (!controller.signal.aborted) {
      signatures.value = rows as Signature[];
      domains.value = scopes as Domain[];
      ready.value = true;
    }
  } catch (reason) {
    if (!controller.signal.aborted) error.value = reason instanceof Error ? reason.message : String(reason);
  } finally {
    if (!controller.signal.aborted) busy.value = false;
  }
}
onMounted(() => { void load(); });
onUnmounted(() => activeController?.abort());
</script>

<template>
  <main class="shell">
    <p class="notice">EXPERIMENT ONLY · Read-only Vue 3 architecture evaluation · Not a production admin interface</p>
    <header>
      <h1>Signature Catalog</h1>
      <button type="button" :disabled="busy" @click="load">Refresh</button>
    </header>
    <div class="filters">
      <label>Search signatures<input v-model="query" type="search" autocomplete="off" placeholder="Name, domain or marker"></label>
      <label>Status<select v-model="statusFilter"><option value="all">Any</option><option value="active">Active</option><option value="inactive">Disabled</option></select></label>
    </div>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <p v-if="busy" role="status">Loading…</p>
    <p v-if="ready" role="status" data-testid="signature-catalog-ready" data-ready="true">Showing {{ filtered.length }} of {{ signatures.length }} signatures</p>
    <div v-if="ready" class="table-wrap">
      <table>
        <thead><tr><th>Name &amp; Marker</th><th>Versions</th><th>Status</th></tr></thead>
        <tbody>
          <tr v-for="signature in filtered" :key="signature.id">
            <td><strong>{{ signature.name }}</strong><small>{{ formatMarker(signature) }}</small></td>
            <td>{{ signature.versions }}</td>
            <td>{{ signature.is_active ? "Active" : "Disabled" }}</td>
          </tr>
          <tr v-if="!filtered.length"><td colspan="3">No matching signatures.</td></tr>
        </tbody>
      </table>
    </div>
    <footer>Read-only experiment · FastAPI and PostgreSQL are unchanged.</footer>
  </main>
</template>

<style>
:root { font: 15px/1.5 system-ui, sans-serif; color: #ebedf2; background: #101725; }
* { box-sizing: border-box; }
body { margin: 0; }
.shell { max-width: 1200px; margin: 32px auto; padding: 0 20px; }
.notice { color: #f4cf85; font-size: .85rem; }
header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
h1 { font-size: 1.65rem; }
.filters { display: flex; flex-wrap: wrap; gap: 16px; margin: 20px 0; }
label { display: grid; gap: 5px; flex: 1 1 220px; }
input,select,button { font: inherit; border: 1px solid #6b7895; background: #202b42; color: inherit; border-radius: 6px; padding: 7px 12px; }
button { cursor: pointer; } button:disabled { opacity: .6; cursor: default; }
:focus-visible { outline: 2px solid #74b6ff; outline-offset: 3px; }
.table-wrap { overflow-x: auto; border: 1px solid #49546a; border-radius: 8px; }
table { width: 100%; border-collapse: collapse; text-align: left; }
th,td { border-bottom: 1px solid #3c465d; padding: 12px 16px; }
th { background: #1b2538; }
small { display: block; overflow-wrap: anywhere; color: #c0c8d8; font-size: .77rem; }
.error { color: #ff9a9a; }
footer { margin-top: 20px; color: #a4afbf; font-size: .8rem; }
</style>
