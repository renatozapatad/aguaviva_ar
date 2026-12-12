/* =====================================================================
   AGUA VIVA AR - CLIENTE PWA OFFLINE-FIRST & PANEL ADMINISTRATIVO RBAC
   ===================================================================== */

const IDB_NAME = 'AguaVivaOfflineDB';
const IDB_VERSION = 1;

const ESTACIONES_RESPALDO = [
  { id_estacion: 'EST-01', nombre: 'Túnel de Agua', nombre_mapudungun: 'Ko Ñi Rüpü', tiene_ar: true, icono: '🦦', especie: 'Coipo (Myocastor coypus)', relato: 'Habitante ribereño del río Biobío que mantiene el equilibrio de humedales y riberas.' },
  { id_estacion: 'EST-02', nombre: 'Ecosistema y Fauna', nombre_mapudungun: 'Kulliñ Mapu', tiene_ar: true, icono: '🦊', especie: 'Zorro Culpeo (Lycalopex culpaeus)', relato: 'Guardián del bosque nativo cordillerano en Santa Bárbara y Quilaco.' },
  { id_estacion: 'EST-03', nombre: 'Turismo Parque Angostura', nombre_mapudungun: 'Püllü Mapu', tiene_ar: true, icono: '🦢', especie: 'Bandurria Austral (Theristicus melanopis)', relato: 'Ave emblemática de los valles precordilleranos y miradores del embalse.' },
  { id_estacion: 'EST-04', nombre: 'Historia Local', nombre_mapudungun: 'Kuifi Kimün', tiene_ar: true, icono: '🏺', especie: 'Patrimonio Cultural Pewenche', relato: 'Memoria ancestral y convivencia histórica en la cuenca alta del Biobío.' },
  { id_estacion: 'EST-05', nombre: 'Central Colbún', nombre_mapudungun: 'Newen Ko', tiene_ar: true, icono: '⚡', especie: 'Turbina Hidroeléctrica Angostura', relato: 'Generación de energía renovable aprovechando el caudal del río Biobío.' },
  { id_estacion: 'EST-07', nombre: 'Medio Ambiente y Cuenca', nombre_mapudungun: 'Itrofill Mongen', tiene_ar: true, icono: '🌲', especie: 'Roble y Quillay Nativo', relato: 'Conservación de biodiversidad y restauración ecológica de la cuenca.' }
];

const state = {
  paseToken: null,
  aceptaCamara: true,
  estaciones: [...ESTACIONES_RESPALDO],
  estacionActiva: null,
  timerInterval: null,
  segundosVisor: 0,
  cameraStream: null,
  adminToken: null,
  adminUser: null,
  adminRol: null
};

// =====================================================================
// 1. GESTOR DE PERSISTENCIA LOCAL INDEXEDDB (OUTBOX UUID v4 + SESIÓN)
// =====================================================================
function abrirIndexedDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains('sesion')) {
        db.createObjectStore('sesion', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('outbox')) {
        db.createObjectStore('outbox', { keyPath: 'uuid' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function guardarSesionLocal(paseToken, aceptaCamara) {
  const db = await abrirIndexedDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('sesion', 'readwrite');
    tx.objectStore('sesion').put({
      id: 'activa',
      pase_token: paseToken,
      acepta_camara: aceptaCamara,
      guardado_en: new Date().toISOString()
    });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function cargarSesionLocal() {
  const db = await abrirIndexedDB();
  return new Promise((resolve) => {
    const tx = db.transaction('sesion', 'readonly');
    const req = tx.objectStore('sesion').get('activa');
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => resolve(null);
  });
}

async function encolarEventoOutbox(evento) {
  const db = await abrirIndexedDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('outbox', 'readwrite');
    tx.objectStore('outbox').put(evento);
    tx.oncomplete = async () => {
      await actualizarContadorOutbox();
      resolve();
    };
    tx.onerror = () => reject(tx.error);
  });
}

async function obtenerEventosOutbox() {
  const db = await abrirIndexedDB();
  return new Promise((resolve) => {
    const tx = db.transaction('outbox', 'readonly');
    const req = tx.objectStore('outbox').getAll();
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => resolve([]);
  });
}

async function limpiarEventosSincronizados(uuids) {
  const db = await abrirIndexedDB();
  return new Promise((resolve) => {
    const tx = db.transaction('outbox', 'readwrite');
    const store = tx.objectStore('outbox');
    uuids.forEach((id) => store.delete(id));
    tx.oncomplete = async () => {
      await actualizarContadorOutbox();
      resolve();
    };
  });
}

async function actualizarContadorOutbox() {
  const pendientes = await obtenerEventosOutbox();
  const badge = document.getElementById('outbox-count');
  if (badge) badge.textContent = pendientes.length;
}

// =====================================================================
// 2. SERVICE WORKER, ESTADO DE RED Y PRECARGA <= 30 MB
// =====================================================================
async function registrarServiceWorker() {
  if ('serviceWorker' in navigator) {
    try {
      await navigator.serviceWorker.register('/sw.js', { scope: '/' });
      await navigator.serviceWorker.ready;
    } catch (err) {
      console.warn('SW no disponible en este contexto:', err);
    }
  }
}

function actualizarIndicadorRed() {
  const pill = document.getElementById('net-status');
  if (!pill) return;
  if (navigator.onLine) {
    pill.className = 'pill online';
    pill.textContent = '● Wi-Fi Recepción (EST-08)';
  } else {
    pill.className = 'pill offline';
    pill.textContent = '▲ Modo Túnel Offline (Sin Red)';
  }
}

function solicitarPrecargaPaqueteSW() {
  const statusEl = document.getElementById('paquete-status');
  if (!navigator.serviceWorker || !navigator.serviceWorker.controller) {
    if (statusEl) statusEl.textContent = 'Catálogo offline listo en almacenamiento local.';
    return;
  }
  const channel = new MessageChannel();
  channel.port1.onmessage = (event) => {
    if (!statusEl) return;
    if (event.data.ok) {
      statusEl.textContent = `Paquete v${event.data.version} verificado con SHA-256 (${event.data.modelosVerificados} modelos 3D listos para túnel).`;
    } else {
      statusEl.textContent = `Aviso de caché: ${event.data.error}`;
    }
  };
  navigator.serviceWorker.controller.postMessage({ type: 'PRECARGAR_PAQUETE' }, [channel.port2]);
}

// =====================================================================
// 3. ENROLAMIENTO ANÓNIMO (RF-05 / RF-06) Y RENDER DE PASE QR OFFLINE
// =====================================================================
function generarMatrizQRSvg(texto) {
  // Genera representación visual determinista del pase QR sin dependencias externas
  let hash = 0;
  for (let i = 0; i < texto.length; i++) {
    hash = ((hash << 5) - hash + texto.charCodeAt(i)) | 0;
  }
  const size = 21;
  let rects = '';
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      const esFinder = (r < 7 && c < 7) || (r < 7 && c >= size - 7) || (r >= size - 7 && c < 7);
      const bit = esFinder
        ? ((r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4)) ? 1 : 0)
        : (((hash ^ (r * 31 + c * 17)) & 1) === 1 ? 1 : 0);
      if (bit) {
        rects += `<rect x="${c * 6}" y="${r * 6}" width="6" height="6" fill="#07111d"/>`;
      }
    }
  }
  return `<svg width="126" height="126" viewBox="0 0 126 126" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Pase QR Anónimo">${rects}</svg>`;
}

async function enrolarVisitante(event) {
  event.preventDefault();
  const aceptaCamara = document.getElementById('chk-camara').checked;
  const rangoEtario = document.getElementById('sel-rango').value;
  const tamanoGrupo = parseInt(document.getElementById('inp-grupo').value, 10) || 1;
  const msgEl = document.getElementById('enrolamiento-msg');

  try {
    const resp = await fetch('/api/v1/pases', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        acepta_camara: aceptaCamara,
        rango_etario: rangoEtario,
        tamano_grupo: tamanoGrupo
      })
    });
    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || 'Error al emitir pase QR');
    }
    const data = await resp.json();
    state.paseToken = data.pase_token;
    state.aceptaCamara = aceptaCamara;
    await guardarSesionLocal(data.pase_token, aceptaCamara);

    mostrarPaseActivo(data.pase_token, aceptaCamara);
    solicitarPrecargaPaqueteSW();
  } catch (err) {
    msgEl.className = 'alert-box error';
    msgEl.textContent = err.message;
    msgEl.classList.remove('hidden');
  }
}

function mostrarPaseActivo(paseToken, aceptaCamara) {
  document.getElementById('card-enrolamiento').classList.add('hidden');
  document.getElementById('card-recorrido').classList.remove('hidden');
  document.getElementById('pase-token-corto').textContent = paseToken.slice(0, 36) + '...';
  document.getElementById('qr-container').innerHTML = generarMatrizQRSvg(paseToken);
  document.getElementById('modo-visor-label').textContent = aceptaCamara
    ? 'WebAR + Visor 3D Interactivo habilitado'
    : 'Modo Lectura y Audioguía (Sin cámara - Privacidad garantizada)';
  renderizarEstaciones();
}

async function cargarCatalogoEstaciones() {
  try {
    const resp = await fetch('/api/v1/paquete/vigente');
    if (resp.ok) {
      const data = await resp.json();
      state.estaciones = data.estaciones.map((apiEst) => {
        const meta = ESTACIONES_RESPALDO.find((r) => r.id_estacion === apiEst.id_estacion) || {};
        return { ...meta, ...apiEst };
      });
    }
  } catch (_) {
    // Mantiene ESTACIONES_RESPALDO si está offline
  }
  renderizarEstaciones();
}

function renderizarEstaciones() {
  const grid = document.getElementById('stations-grid');
  if (!grid) return;
  grid.innerHTML = '';

  state.estaciones.forEach((est) => {
    const card = document.createElement('article');
    card.className = 'station-card';
    card.innerHTML = `
      <div>
        <div class="station-header">
          <span class="station-code">${est.id_estacion}</span>
          <span style="font-size:1.5rem">${est.icono || '🌿'}</span>
        </div>
        <h3 style="margin-top:0.5rem">${est.nombre}</h3>
        <div class="mapudungun">${est.nombre_mapudungun}</div>
        <p style="font-size:0.84rem; color:var(--text-secondary); margin-top:0.45rem;">${est.relato || ''}</p>
      </div>
      <div style="display:flex; gap:0.5rem; flex-wrap:wrap; margin-top:0.5rem;">
        <button class="btn btn-primary" style="flex:1" onclick="abrirEstacionAR('${est.id_estacion}')">
          Escanear QR / Abrir AR
        </button>
        <button class="btn btn-secondary" onclick="registrarSoloTransitoQR('${est.id_estacion}')" title="Simula escaneo rápido < 5s">
          Solo QR
        </button>
      </div>
    `;
    grid.appendChild(card);
  });
}

// =====================================================================
// 4. VISOR WEBAR (<model-viewer>) Y DIFERENCIACIÓN RF-02 (< 5s vs >= 5s)
// =====================================================================
function generarUUIDv4() {
  if (crypto.randomUUID) return crypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

async function registrarSoloTransitoQR(idEstacion) {
  if (!state.paseToken) return;
  const evento = {
    uuid: generarUUIDv4(),
    id_estacion: idEstacion,
    abrio_visor: false,
    duracion_seg: 1,
    fecha_dispositivo: new Date().toISOString()
  };
  await encolarEventoOutbox(evento);
  notificarSync(`Escaneo QR en ${idEstacion} guardado como TRÁNSITO (UUID: ${evento.uuid.slice(0, 8)}...).`);
  if (navigator.onLine) await sincronizarConRecepcion();
}

async function abrirEstacionAR(idEstacion) {
  const est = state.estaciones.find((e) => e.id_estacion === idEstacion);
  if (!est) return;

  state.estacionActiva = est;
  state.segundosVisor = 0;

  document.getElementById('ar-modal-title').textContent = `${est.id_estacion}: ${est.nombre} (${est.nombre_mapudungun})`;
  document.getElementById('ar-especie-nombre').textContent = est.especie || est.nombre;
  document.getElementById('ar-especie-relato').textContent = est.relato || '';
  document.getElementById('ar-creature-icon').textContent = est.icono || '🦦';

  const mv = document.getElementById('ar-model-viewer');
  const fallbackBox = document.querySelector('.ar-fallback-3d');

  if (est.modelo_disponible && est.modelo_url) {
    mv.setAttribute('src', est.modelo_url);
    mv.classList.remove('hidden');
    mv.style.width = '100%';
    mv.style.height = '280px';
  if (fallbackBox) fallbackBox.classList.add('hidden');
  } else {
  mv.removeAttribute('src');
  mv.classList.add('hidden');
  if (fallbackBox) fallbackBox.classList.remove('hidden');
}

  // Cámara WebAR exclusivamente en memoria volátil (0 bytes grabados/enviados - RNF-02)
  const videoEl = document.getElementById('ar-camera-video');
  if (state.aceptaCamara && navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
    try {
      state.cameraStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
        audio: false
      });
      videoEl.srcObject = state.cameraStream;
      videoEl.classList.remove('hidden');
    } catch (_) {
      videoEl.classList.add('hidden');
    }
  } else {
    videoEl.classList.add('hidden');
  }

  actualizarBadgeTemporizador();
  document.getElementById('ar-modal-backdrop').classList.remove('hidden');

  clearInterval(state.timerInterval);
  state.timerInterval = setInterval(() => {
    state.segundosVisor++;
    actualizarBadgeTemporizador();
  }, 1000);
}

function actualizarBadgeTemporizador() {
  const secEl = document.getElementById('ar-seconds');
  const tipoEl = document.getElementById('ar-tipo-badge');
  secEl.textContent = `${state.segundosVisor}s`;

  if (state.segundosVisor >= 5) {
    tipoEl.textContent = 'INTERACCIÓN (≥ 5s)';
    tipoEl.style.color = '#86efac';
  } else {
    tipoEl.textContent = 'TRÁNSITO (< 5s)';
    tipoEl.style.color = '#fde68a';
  }
}

async function cerrarEstacionAR() {
  clearInterval(state.timerInterval);
  document.getElementById('ar-modal-backdrop').classList.add('hidden');

  if (state.cameraStream) {
    state.cameraStream.getTracks().forEach((t) => t.stop());
    state.cameraStream = null;
  }

  if (state.estacionActiva && state.paseToken) {
    const duracion = state.segundosVisor;
    const clasificacion = duracion >= 5 ? 'INTERACCIÓN' : 'TRÁNSITO';
    const evento = {
      uuid: generarUUIDv4(),
      id_estacion: state.estacionActiva.id_estacion,
      abrio_visor: true,
      duracion_seg: duracion,
      fecha_dispositivo: new Date().toISOString()
    };
    await encolarEventoOutbox(evento);
    notificarSync(
      `Evento ${clasificacion} (${duracion}s) en ${evento.id_estacion} guardado en IndexedDB Outbox.`
    );
    if (navigator.onLine) {
      await sincronizarConRecepcion();
    }
  }
  state.estacionActiva = null;
}

// =====================================================================
// 5. SINCRONIZACIÓN IDEMPOTENTE CON RECEPCIÓN (POST /api/v1/sync)
// =====================================================================
function notificarSync(texto, esError = false) {
  const box = document.getElementById('sync-feedback');
  if (!box) return;
  box.textContent = texto;
  box.className = esError ? 'alert-box error' : 'alert-box';
  box.classList.remove('hidden');
}

async function sincronizarConRecepcion() {
  if (!state.paseToken) {
    notificarSync('Primero debes emitir o cargar un pase QR activo.', true);
    return;
  }
  const pendientes = await obtenerEventosOutbox();
  if (pendientes.length === 0) {
    notificarSync('Cola IndexedDB al día: 0 eventos pendientes por sincronizar.');
    return;
  }

  try {
    const resp = await fetch('/api/v1/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pase_token: state.paseToken,
        eventos: pendientes
      })
    });
    const data = await resp.json();
    if (!resp.ok) {
      throw new Error(data.detail || 'Error al sincronizar lote');
    }

    await limpiarEventosSincronizados(pendientes.map((e) => e.uuid));
    notificarSync(
      `Sincronización SQLite WAL exitosa: ${data.aceptados} nuevos aceptados, ${data.duplicados_ignorados} duplicados ignorados.`
    );
  } catch (err) {
    notificarSync(`En espera de Wi-Fi en recepción (EST-08): ${err.message}`, true);
  }
}

// =====================================================================
// 6. PANEL ADMINISTRATIVO CON CONTROL RBAC DENY-BY-DEFAULT
// =====================================================================
function cambiarVistaPrincipal(modo) {
  const secVisitante = document.getElementById('vista-visitante');
  const secAdmin = document.getElementById('vista-admin');
  const btnVis = document.getElementById('btn-mode-visitante');
  const btnAdm = document.getElementById('btn-mode-admin');

  if (modo === 'admin') {
    secVisitante.classList.add('hidden');
    secAdmin.classList.remove('hidden');
    btnAdm.classList.add('active');
    btnVis.classList.remove('active');
  } else {
    secAdmin.classList.add('hidden');
    secVisitante.classList.remove('hidden');
    btnVis.classList.add('active');
    btnAdm.classList.remove('active');
  }
}

async function iniciarSesionAdmin(event) {
  event.preventDefault();
  const username = document.getElementById('adm-user').value.trim();
  const password = document.getElementById('adm-pass').value;
  const errEl = document.getElementById('login-error');

  try {
    const resp = await fetch('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || 'Acceso denegado');

    state.adminToken = data.access_token;
    state.adminUser = data.username;
    state.adminRol = data.rol;
    errEl.classList.add('hidden');

    renderizarPanelPorRol();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
}

function cerrarSesionAdmin() {
  state.adminToken = null;
  state.adminUser = null;
  state.adminRol = null;
  document.getElementById('admin-login-card').classList.remove('hidden');
  document.getElementById('admin-workspace').classList.add('hidden');
}

function renderizarPanelPorRol() {
  document.getElementById('admin-login-card').classList.add('hidden');
  document.getElementById('admin-workspace').classList.remove('hidden');
  document.getElementById('admin-role-badge').textContent = `${state.adminUser} (Rol: ${state.adminRol.toUpperCase()})`;

  // Ocultar todos los módulos primero (Deny-by-Default en UI también)
  ['mod-guia', 'mod-administracion', 'mod-coordinacion', 'mod-ti'].forEach((id) => {
    document.getElementById(id).classList.add('hidden');
  });

  if (state.adminRol === 'guia') {
    document.getElementById('mod-guia').classList.remove('hidden');
  } else if (state.adminRol === 'administracion') {
    document.getElementById('mod-administracion').classList.remove('hidden');
    cargarMetricasDashboard();
  } else if (state.adminRol === 'coordinacion') {
    document.getElementById('mod-coordinacion').classList.remove('hidden');
  } else if (state.adminRol === 'ti') {
    document.getElementById('mod-ti').classList.remove('hidden');
    cargarAuditoriaTI();
  }
}

async function cargarMetricasDashboard() {
  const tbody = document.getElementById('metrics-tbody');
  const chart = document.getElementById('metrics-chart');
  tbody.innerHTML = '<tr><td colspan="4">Cargando métricas con umbral k ≥ 5...</td></tr>';

  try {
    const resp = await fetch('/api/v1/reportes/metricas?k=5', {
      headers: { Authorization: `Bearer ${state.adminToken}` }
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || 'Error al cargar métricas');

    tbody.innerHTML = '';
    chart.innerHTML = '';

    if (data.metricas.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4">Aún no existen eventos sincronizados en la base de datos.</td></tr>';
      return;
    }

    const maxEventos = Math.max(1, ...data.metricas.map((m) => m.transitos + m.interacciones));

    data.metricas.forEach((fila) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><strong>${fila.estacion}</strong></td>
        <td>${fila.sesiones}</td>
        <td>${fila.transitos}</td>
        <td>${fila.interacciones}</td>
      `;
      tbody.appendChild(tr);

      const total = fila.transitos + fila.interacciones;
      const pct = Math.round((total / maxEventos) * 100);
      const bar = document.createElement('div');
      bar.className = 'bar-row';
      bar.innerHTML = `
        <div class="bar-label">
          <span>${fila.estacion}</span>
          <span>${fila.sesiones} sesiones | ${fila.interacciones} interacciones / ${fila.transitos} tránsitos</span>
        </div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
      `;
      chart.appendChild(bar);
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="4" style="color:#fecaca">${err.message}</td></tr>`;
  }
}

async function descargarCSVProtegido() {
  try {
    const resp = await fetch('/api/v1/reportes/csv', {
      headers: { Authorization: `Bearer ${state.adminToken}` }
    });
    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || 'No autorizado');
    }
    const csvText = await resp.text();
    const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'reporte_aguaviva_angostura.csv';
    a.click();
    URL.revokeObjectURL(url);
  } catch (err) {
    alert(err.message);
  }
}

async function subirArchivoGLB(event) {
  event.preventDefault();
  const idEstacion = document.getElementById('glb-estacion').value;
  const fileInput = document.getElementById('glb-file');
  const statusEl = document.getElementById('glb-upload-msg');

  if (!fileInput.files.length) return;
  const archivo = fileInput.files[0];

  if (archivo.size > 26214400) {
    statusEl.className = 'alert-box error';
    statusEl.textContent = 'Archivo rechazado: supera el máximo permitido de 25 MB.';
    statusEl.classList.remove('hidden');
    return;
  }

  const formData = new FormData();
  formData.append('archivo', archivo, archivo.name);

  try {
    const resp = await fetch(`/api/v1/contenidos/glb?id_estacion=${encodeURIComponent(idEstacion)}`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${state.adminToken}` },
      body: formData
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || 'Error al validar archivo .glb');

    statusEl.className = 'alert-box';
    statusEl.textContent = `Modelo 3D verificado (magic bytes b'glTF') y publicado en ${data.id_estacion} (SHA-256: ${data.sha256.slice(0, 16)}...).`;
    statusEl.classList.remove('hidden');
  } catch (err) {
    statusEl.className = 'alert-box error';
    statusEl.textContent = err.message;
    statusEl.classList.remove('hidden');
  }
}

async function ejecutarSupresionARCO(event) {
  event.preventDefault();
  const paseToken = document.getElementById('arco-token').value.trim();
  const motivo = document.getElementById('arco-motivo').value.trim();
  const msgEl = document.getElementById('arco-msg');

  try {
    const resp = await fetch('/api/v1/ti/supresion', {
      method: 'DELETE',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${state.adminToken}`
      },
      body: JSON.stringify({ pase_token: paseToken, motivo })
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || 'No se pudo ejecutar la supresión');

    msgEl.className = 'alert-box';
    msgEl.textContent = `Supresión en cascada ejecutada (${data.normativa}). Registros eliminados: ${data.sesiones_eliminadas}.`;
    msgEl.classList.remove('hidden');
    cargarAuditoriaTI();
  } catch (err) {
    msgEl.className = 'alert-box error';
    msgEl.textContent = err.message;
    msgEl.classList.remove('hidden');
  }
}

async function cargarAuditoriaTI() {
  const tbody = document.getElementById('audit-tbody');
  try {
    const resp = await fetch('/api/v1/ti/auditoria?limite=30', {
      headers: { Authorization: `Bearer ${state.adminToken}` }
    });
    const logs = await resp.json();
    if (!resp.ok) throw new Error(logs.detail || 'Error al consultar auditoría');

    tbody.innerHTML = '';
    logs.forEach((log) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${log.fecha_utc}</td>
        <td><strong>${log.actor}</strong></td>
        <td>${log.accion}</td>
        <td>${log.detalle}</td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="4">${err.message}</td></tr>`;
  }
}

// =====================================================================
// INICIALIZACIÓN AL CARGAR LA PWA
// =====================================================================
window.addEventListener('DOMContentLoaded', async () => {
  await registrarServiceWorker();
  actualizarIndicadorRed();
  window.addEventListener('online', () => {
    actualizarIndicadorRed();
    sincronizarConRecepcion();
  });
  window.addEventListener('offline', actualizarIndicadorRed);

  await cargarCatalogoEstaciones();
  await actualizarContadorOutbox();

  const sesionGuardada = await cargarSesionLocal();
  if (sesionGuardada && sesionGuardada.pase_token) {
    state.paseToken = sesionGuardada.pase_token;
    state.aceptaCamara = sesionGuardada.acepta_camara;
    mostrarPaseActivo(sesionGuardada.pase_token, sesionGuardada.acepta_camara);
  }
});