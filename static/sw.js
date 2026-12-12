const CACHE_SHELL = 'aguaviva-shell-v1.0.2';
const CACHE_PAQUETE = 'aguaviva-paquete-ar-v1.0.2';
const LIMITE_PAQUETE_BYTES = 31457280; // 30 MB estrictos (RNF-01)

const CORE_ASSETS = [
  '/',
  '/static/index.html',
  '/static/styles.css',
  '/static/app.js',
  '/static/model-viewer.min.js',
  '/static/manifest.json'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_SHELL).then((cache) => cache.addAll(CORE_ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key !== CACHE_SHELL && key !== CACHE_PAQUETE)
          .map((key) => caches.delete(key))
      )
    )
  );
  self.clients.claim();
});

async function calcularSha256Hex(arrayBuffer) {
  const hashBuffer = await crypto.subtle.digest('SHA-256', arrayBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function precargarPaqueteOffline(clientPort) {
  const cachePaquete = await caches.open(CACHE_PAQUETE);

  try {
    let paquete = null;
    let desdeCacheLocal = false;

    try {
      const resp = await fetch('/api/v1/paquete/vigente', { cache: 'no-store' });
      if (!resp.ok) throw new Error('No se pudo obtener el manifiesto del paquete.');
      paquete = await resp.json();

      if (paquete.tamano_total_bytes > LIMITE_PAQUETE_BYTES) {
        throw new Error(`El paquete excede el límite de 30 MB (${paquete.tamano_total_bytes} bytes).`);
      }

      await cachePaquete.put('/api/v1/paquete/vigente', new Response(JSON.stringify(paquete), {
        headers: { 'Content-Type': 'application/json' }
      }));
    } catch (netErr) {
      // Si estamos en modo avión / túnel sin red, leer el manifiesto ya guardado en caché
      const cachedManifest = await cachePaquete.match('/api/v1/paquete/vigente');
      if (!cachedManifest) {
        throw new Error('Sin conexión y aún no se ha descargado el paquete offline.');
      }
      paquete = await cachedManifest.json();
      desdeCacheLocal = true;
    }

    let descargados = 0;
    const disponibles = paquete.estaciones.filter((e) => e.modelo_disponible && e.sha256);

    for (const est of disponibles) {
      let buffer = null;

      if (!desdeCacheLocal) {
        const modResp = await fetch(est.modelo_url, { cache: 'no-store' });
        if (modResp.ok) {
          buffer = await modResp.arrayBuffer();
        }
      }

      if (!buffer) {
        const cachedModel = await cachePaquete.match(est.modelo_url);
        if (!cachedModel) continue;
        buffer = await cachedModel.arrayBuffer();
      }

      const hashCalculado = await calcularSha256Hex(buffer);

      // Verificación criptográfica SHA-256 (Ley 21.459 Art. 4 / TC-OFF-03)
      if (hashCalculado !== est.sha256) {
        throw new Error(`Integridad SHA-256 comprometida en ${est.id_estacion}`);
      }

      if (!desdeCacheLocal) {
        await cachePaquete.put(est.modelo_url, new Response(buffer, {
          headers: { 'Content-Type': 'model/gltf-binary' }
        }));
      }
      descargados++;
    }

    if (clientPort) {
      clientPort.postMessage({
        ok: true,
        version: paquete.version_paquete,
        modelosVerificados: descargados,
        totalEstaciones: paquete.estaciones.length
      });
    }
  } catch (err) {
    if (clientPort) {
      clientPort.postMessage({ ok: false, error: err.message });
    }
  }
}

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'PRECARGAR_PAQUETE') {
    event.waitUntil(precargarPaqueteOffline(event.ports[0]));
  }
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);

  // Nunca interceptar mutaciones POST/DELETE (las gestiona IndexedDB Outbox)
  if (event.request.method !== 'GET') return;

  // Catálogo del paquete: Network-First con fallback a caché offline en el túnel
  if (url.pathname === '/api/v1/paquete/vigente') {
    event.respondWith(
      fetch(event.request)
        .then(async (networkResp) => {
          const clone = networkResp.clone();
          const cache = await caches.open(CACHE_PAQUETE);
          cache.put(event.request, clone);
          return networkResp;
        })
        .catch(() => caches.match(event.request))
    );
    return;
  }

  // Archivos estáticos y modelos .glb: Cache-First para respuesta <= 3s en modo avión
  if (url.pathname === '/' || url.pathname.startsWith('/static/')) {
    event.respondWith(
      caches.match(event.request, { ignoreSearch: true }).then((cached) => {
        if (cached) return cached;
        return fetch(event.request).then(async (resp) => {
          if (resp.ok) {
            const cache = await caches.open(CACHE_SHELL);
            cache.put(event.request, resp.clone());
          }
          return resp;
        });
      })
    );
  }
});