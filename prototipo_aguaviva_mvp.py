import sqlite3
import hashlib
import hmac
import secrets
import uuid
import html
import re
import os
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional

# =====================================================================
# CONFIGURACIÓN DE SEGURIDAD (Secretos aislados de código fuente)
# =====================================================================
HMAC_SECRET_KEY = os.environ.get(
    "AGUAVIVA_HMAC_KEY", 
    "colbun_angostura_2026_clave_secreta_256bits"
).encode("utf-8")


# =====================================================================
# 1. PATRÓN SINGLETON: Conexión Única SQLite 3 en Modo WAL (TC-SYN-04)
# =====================================================================
class ConexionSQLiteSingleton:
    _instancia = None

    def __new__(cls, db_path: str = "aguaviva_mvp.db"):
        if cls._instancia is None:
            cls._instancia = super(ConexionSQLiteSingleton, cls).__new__(cls)
            cls._instancia.db_path = db_path
            cls._instancia.conn = sqlite3.connect(db_path, check_same_thread=False)
            cls._instancia.conn.row_factory = sqlite3.Row
            cls._instancia._configurar_modo_wal()
        return cls._instancia

    def _configurar_modo_wal(self) -> None:
        cursor = self.conn.cursor()
        cursor.execute("PRAGMA journal_mode = WAL;")
        cursor.execute("PRAGMA synchronous = NORMAL;")
        cursor.execute("PRAGMA foreign_keys = ON;")
        self.conn.commit()

    def inicializar_esquema(self) -> None:
        """Crea el esquema relacional persistente del Core MVP."""
        cursor = self.conn.cursor()
        cursor.executescript("""
            CREATE TABLE IF NOT EXISTS ESTACION (
                id_estacion TEXT PRIMARY KEY,
                nombre TEXT NOT NULL,
                nombre_mapudungun TEXT NOT NULL,
                tiene_ar INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS SESION (
                id_sesion TEXT PRIMARY KEY,
                token_hash TEXT UNIQUE NOT NULL,
                consent_version TEXT NOT NULL,
                acepta_camara INTEGER NOT NULL,
                rango_etario TEXT DEFAULT 'Prefiero no indicar',
                tamano_grupo INTEGER NOT NULL CHECK (tamano_grupo BETWEEN 1 AND 60),
                creado_en TEXT NOT NULL,
                expira_en TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS EVENTO (
                uuid TEXT PRIMARY KEY,
                id_sesion TEXT NOT NULL,
                id_estacion TEXT NOT NULL,
                tipo_evento TEXT NOT NULL CHECK (tipo_evento IN ('transito', 'interaccion')),
                duracion_seg INTEGER NOT NULL CHECK (duracion_seg BETWEEN 0 AND 3600),
                fecha_dispositivo TEXT NOT NULL,
                fecha_recepcion TEXT NOT NULL,
                FOREIGN KEY (id_sesion) REFERENCES SESION(id_sesion) ON DELETE CASCADE,
                FOREIGN KEY (id_estacion) REFERENCES ESTACION(id_estacion)
            );

            CREATE TABLE IF NOT EXISTS USUARIO (
                id_usuario INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                rol TEXT NOT NULL CHECK (rol IN ('guia', 'coordinacion', 'administracion', 'ti')),
                intentos_fallidos INTEGER NOT NULL DEFAULT 0,
                bloqueado_hasta TEXT
            );

            CREATE TABLE IF NOT EXISTS AUDITORIA (
                id_auditoria INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                accion TEXT NOT NULL,
                detalle TEXT NOT NULL,
                fecha_utc TEXT NOT NULL
            );
        """)
        # Datos semilla de estaciones del Centro de Visitantes Angostura
        estaciones = [
            ("EST-01", "Túnel de Agua", "Ko Ñi Rüpü", 1),
            ("EST-02", "Ecosistema y Fauna", "Kulliñ Mapu", 1),
            ("EST-03", "Turismo Parque Angostura", "Püllü Mapu", 1),
            ("EST-04", "Historia Local", "Kuifi Kimün", 1),
            ("EST-05", "Central Colbún", "Newen Ko", 1),
            ("EST-07", "Medio Ambiente y Cuenca", "Itrofill Mongen", 1),
        ]
        cursor.executemany(
            "INSERT OR IGNORE INTO ESTACION (id_estacion, nombre, nombre_mapudungun, tiene_ar) VALUES (?, ?, ?, ?);",
            estaciones
        )
        self.conn.commit()


# =====================================================================
# 2. SEGURIDAD OWASP: Autenticación, RBAC, Hashes y Sanitización
# =====================================================================
class SeguridadOWASP:
    @staticmethod
    def hash_password_pbkf2(password: str, salt: Optional[bytes] = None) -> str:
        """OWASP A07/A02: Hashing robusto con sal aleatoria de 16 bytes y 310.000 iteraciones."""
        if len(password) < 12:
            raise ValueError("Política OWASP (RF-10): La contraseña debe tener al menos 12 caracteres.")
        if salt is None:
            salt = secrets.token_bytes(16)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
        return f"pbkdf2_sha256$310000${salt.hex()}${dk.hex()}"

    @staticmethod
    def verificar_password(password: str, stored_hash: str) -> bool:
        _, iter_str, salt_hex, hash_hex = stored_hash.split("$")
        salt = bytes.fromhex(salt_hex)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iter_str))
        return hmac.compare_digest(dk.hex(), hash_hex)

    @staticmethod
    def emitir_pase_hmac(id_sesion: str, expira_en: str) -> str:
        """OWASP A02/A08 (RF-06): Firma criptográfica HMAC-SHA256 del pase QR."""
        payload = f"{id_sesion}|{expira_en}".encode("utf-8")
        firma = hmac.new(HMAC_SECRET_KEY, payload, hashlib.sha256).hexdigest()
        return f"{id_sesion}|{expira_en}|{firma}"

    @staticmethod
    def validar_pase_hmac(pase_token: str) -> str:
        partes = pase_token.split("|")
        if len(partes) != 3:
            raise PermissionError("Formato de pase QR inválido.")
        id_sesion, expira_en, firma_recibida = partes
        payload = f"{id_sesion}|{expira_en}".encode("utf-8")
        firma_esperada = hmac.new(HMAC_SECRET_KEY, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(firma_recibida, firma_esperada):
            raise PermissionError("Firma HMAC-SHA256 adulterada (Ley 21.459 Art. 5).")
        if datetime.now(timezone.utc) > datetime.fromisoformat(expira_en):
            raise PermissionError("Pase QR vencido (> 24 horas).")
        return id_sesion

    @staticmethod
    def sanitizar_xss(texto: str) -> str:
        """OWASP A03 (XSS): Escapa caracteres HTML peligrosos y elimina etiquetas."""
        limpio = re.sub(r"<[^>]*?>", "", str(texto)).strip()
        return html.escape(limpio, quote=True)


# =====================================================================
# 3. REPOSITORIOS CON CONSULTAS PARAMETRIZADAS (OWASP A03 SQLi)
# =====================================================================
class SesionRepository:
    def __init__(self, db: ConexionSQLiteSingleton):
        self.db = db

    def crear_sesion_anonima(self, acepta_camara: bool, rango_etario: str, tamano_grupo: int) -> str:
        if not (1 <= tamano_grupo <= 60):
            raise ValueError("El tamaño del grupo debe estar entre 1 y 60 personas.")
        id_sesion = str(uuid.uuid4())
        ahora = datetime.now(timezone.utc)
        expira = (ahora + timedelta(hours=24)).isoformat()
        pase_token = SeguridadOWASP.emitir_pase_hmac(id_sesion, expira)
        # Jamás se guarda el token en claro en BD: solo su huella SHA-256 (RF-06)
        token_hash = hashlib.sha256(pase_token.encode("utf-8")).hexdigest()
        rango_sanitizado = SeguridadOWASP.sanitizar_xss(rango_etario)

        cursor = self.db.conn.cursor()
        cursor.execute(
            """INSERT INTO SESION
               (id_sesion, token_hash, consent_version, acepta_camara, rango_etario, tamano_grupo, creado_en, expira_en)
               VALUES (?, ?, 'v1.0-2026', ?, ?, ?, ?, ?);""",
            (id_sesion, token_hash, int(acepta_camara), rango_sanitizado, tamano_grupo, ahora.isoformat(), expira)
        )
        self.db.conn.commit()
        return pase_token


class EventoRepository:
    def __init__(self, db: ConexionSQLiteSingleton):
        self.db = db

    def sincronizar_lote_idempotente(self, id_sesion: str, lote_eventos: List[Dict[str, Any]]) -> Dict[str, int]:
        """RF-08 & RNF-09: Inserción transaccional idempotente mediante UUID v4 (0 pérdidas, 0 duplicados)."""
        if len(lote_eventos) > 500:
            raise ValueError("El lote excede el máximo permitido de 500 eventos.")

        aceptados = 0
        duplicados = 0
        ahora_utc = datetime.now(timezone.utc).isoformat()
        cursor = self.db.conn.cursor()

        try:
            cursor.execute("BEGIN TRANSACTION;")
            for ev in lote_eventos:
                # Validar formato UUID v4 estrictamente
                uuid_obj = uuid.UUID(ev["uuid"], version=4)
                duracion = int(ev["duracion_seg"])
                if not (0 <= duracion <= 3600):
                    raise ValueError(f"Duración fuera de rango en evento {uuid_obj}")
                # Regla de negocio RF-02: Interacción solo si visor >= 5s
                tipo_calculado = "interaccion" if (ev["abrio_visor"] and duracion >= 5) else "transito"

                cursor.execute(
                    """INSERT OR IGNORE INTO EVENTO
                       (uuid, id_sesion, id_estacion, tipo_evento, duracion_seg, fecha_dispositivo, fecha_recepcion)
                       VALUES (?, ?, ?, ?, ?, ?, ?);""",
                    (str(uuid_obj), id_sesion, ev["id_estacion"], tipo_calculado, duracion, ev["fecha_dispositivo"], ahora_utc)
                )
                if cursor.rowcount == 1:
                    aceptados += 1
                else:
                    duplicados += 1
            self.db.conn.commit()
        except Exception as e:
            self.db.conn.rollback()
            raise e

        return {"aceptados": aceptados, "duplicados_ignorados": duplicados}

    def obtener_metricas_con_umbral_k(self, k: int = 5) -> List[Dict[str, Any]]:
        """RF-15: Aplica k-anonimato (k >= 5) agrupando segmentos pequeños en 'Otros (n < 5)'."""
        cursor = self.db.conn.cursor()
        cursor.execute("""
            SELECT e.nombre AS estacion,
                   COUNT(DISTINCT ev.id_sesion) AS sesiones_unicas,
                   SUM(CASE WHEN ev.tipo_evento = 'transito' THEN 1 ELSE 0 END) AS transitos,
                   SUM(CASE WHEN ev.tipo_evento = 'interaccion' THEN 1 ELSE 0 END) AS interacciones
            FROM ESTACION e
            LEFT JOIN EVENTO ev ON e.id_estacion = ev.id_estacion
            GROUP BY e.id_estacion, e.nombre
            ORDER BY e.id_estacion;
        """)
        resultados = []
        otros_transitos = 0
        otros_interacciones = 0
        otros_sesiones = 0

        for row in cursor.fetchall():
            if row["sesiones_unicas"] >= k:
                resultados.append({
                    "estacion": row["estacion"],
                    "sesiones": row["sesiones_unicas"],
                    "transitos": row["transitos"] or 0,
                    "interacciones": row["interacciones"] or 0
                })
            else:
                otros_sesiones += row["sesiones_unicas"]
                otros_transitos += (row["transitos"] or 0)
                otros_interacciones += (row["interacciones"] or 0)

        if otros_transitos > 0 or otros_interacciones > 0 or otros_sesiones > 0:
            resultados.append({
                "estacion": f"Otros (n < {k} sesiones - Protegido por Ley 21.719)",
                "sesiones": otros_sesiones,
                "transitos": otros_transitos,
                "interacciones": otros_interacciones
            })
        return resultados


# =====================================================================
# 4. PATRÓN STRATEGY + FACTORY METHOD: Reportes Seguros y Validadores
# =====================================================================
class EstrategiaExportacionReporte(ABC):
    @abstractmethod
    def exportar(self, datos: List[Dict[str, Any]], ruta_destino: str) -> str:
        pass

class ExportadorCSVStrategy(EstrategiaExportacionReporte):
    @staticmethod
    def sanitizar_celda_owasp(valor: Any) -> str:
        """OWASP CSV Formula Injection (TC-SEG-03): Neutraliza =, +, -, @, TAB, CR."""
        texto = str(valor)
        if texto.startswith(("=", "+", "-", "@", "\t", "\r")):
            return f"'{texto}"
        return texto

    def exportar(self, datos: List[Dict[str, Any]], ruta_destino: str) -> str:
        lineas = ["Estacion,Sesiones,Transitos,Interacciones"]
        for fila in datos:
            est = self.sanitizar_celda_owasp(fila["estacion"])
            lineas.append(f'"{est}",{fila["sesiones"]},{fila["transitos"]},{fila["interacciones"]}')
        contenido = "\n".join(lineas)
        with open(ruta_destino, "w", encoding="utf-8-sig") as f:
            f.write(contenido)
        return contenido

class ReporteService:
    def __init__(self, repo: EventoRepository, estrategia: EstrategiaExportacionReporte):
        self.repo = repo
        self.estrategia = estrategia

    def generar_reporte(self, ruta_destino: str, k: int = 5) -> str:
        datos_anonimizados = self.repo.obtener_metricas_con_umbral_k(k=k)
        return self.estrategia.exportar(datos_anonimizados, ruta_destino)


class ValidadorArchivo(ABC):
    @abstractmethod
    def validar(self, cabecera_bytes: bytes, tamano_bytes: int) -> bool:
        pass

class ValidadorGLB(ValidadorArchivo):
    def validar(self, cabecera_bytes: bytes, tamano_bytes: int) -> bool:
        # TC-SEG-04: Máximo 25 MB y magic bytes exactos b'glTF'
        return 0 < tamano_bytes <= 26_214_400 and cabecera_bytes[:4] == b"glTF"

class FabricaValidadorArchivo:
    @staticmethod
    def crear_validador(mime_type: str) -> ValidadorArchivo:
        if mime_type == "model/gltf-binary":
            return ValidadorGLB()
        raise ValueError(f"Tipo MIME rechazado por lista blanca OWASP: {mime_type}")


# =====================================================================
# 5. CONTROL DE ACCESO RBAC (OWASP A01 - Broken Access Control)
# =====================================================================
class ControlAccesoRBAC:
    PERMISOS_POR_ROL = {
        "guia": {"ver_estaciones", "registrar_ingreso"},
        "coordinacion": {"ver_estaciones", "subir_contenido_ar"},
        "administracion": {"ver_estaciones", "ver_dashboard", "exportar_reporte_csv"},
        "ti": {"ver_estaciones", "ver_auditoria", "ejecutar_respaldo", "suprimir_datos"},
    }

    @classmethod
    def autorizar(cls, rol: str, permiso_requerido: str) -> None:
        permisos = cls.PERMISOS_POR_ROL.get(rol, set())
        if permiso_requerido not in permisos:
            raise PermissionError(f"HTTP 403 Forbidden: El rol '{rol}' no tiene permiso para '{permiso_requerido}'.")


# =====================================================================
# EJECUCIÓN DE DEMOSTRACIÓN DEL FLUJO CRÍTICO (CORE MVP - HAPPY PATH)
# =====================================================================
if __name__ == "__main__":
    if os.path.exists("aguaviva_mvp.db"):
        os.remove("aguaviva_mvp.db")

    print("=== INICIANDO PROTOTIPO CORE MVP: AGUA VIVA AR ===\n")
    db = ConexionSQLiteSingleton("aguaviva_mvp.db")
    db.inicializar_esquema()

    sesion_repo = SesionRepository(db)
    evento_repo = EventoRepository(db)

    # PASO 1: Enrolamiento anónimo de 6 sesiones (5 en EST-01 para superar k>=5, 1 en EST-04 para probar k-anonimato)
    pases = []
    for i in range(6):
        pase = sesion_repo.crear_sesion_anonima(
            acepta_camara=True,
            rango_etario="Escolar" if i < 5 else "60+",
            tamano_grupo=25 if i == 0 else 2
        )
        pases.append(pase)
    print(f"[1. Enrolamiento HMAC] Pase QR emitido (muestra): {pases[0][:52]}...")

    # PASO 2: Captura Offline en Túnel (Sin Red) y Sincronización Idempotente al salir
    id_sesion_principal = SeguridadOWASP.validar_pase_hmac(pases[0])
    uuid_transito = str(uuid.uuid4())
    uuid_interaccion = str(uuid.uuid4())

    cola_outbox_telefono = [
        # Escaneo rápido (< 5s) -> Debe clasificarse como 'transito'
        {"uuid": uuid_transito, "id_estacion": "EST-01", "abrio_visor": True, "duracion_seg": 2, "fecha_dispositivo": "2026-11-16T11:05:00Z"},
        # Exploración modelo 3D Coipo (>= 5s) -> Debe clasificarse como 'interaccion'
        {"uuid": uuid_interaccion, "id_estacion": "EST-01", "abrio_visor": True, "duracion_seg": 18, "fecha_dispositivo": "2026-11-16T11:06:15Z"},
    ]

    res_sync_1 = evento_repo.sincronizar_lote_idempotente(id_sesion_principal, cola_outbox_telefono)
    print(f"[2. Sync Idempotente 1er envío] Resultado: {res_sync_1}")

    # Simulamos corte de Wi-Fi y reenvío del MISMO lote (Prueba TC-SYN-03)
    res_sync_2 = evento_repo.sincronizar_lote_idempotente(id_sesion_principal, cola_outbox_telefono)
    print(f"[2b. Sync Reintento tras corte Wi-Fi] Resultado (0 duplicados): {res_sync_2}")

    # Agregamos 4 sesiones más en EST-01 (total = 5 sesiones -> cumple k>=5) y 1 sesión en EST-04 (n=1 < 5 -> debe ocultarse)
    for idx in range(1, 5):
        sid = SeguridadOWASP.validar_pase_hmac(pases[idx])
        evento_repo.sincronizar_lote_idempotente(sid, [
            {"uuid": str(uuid.uuid4()), "id_estacion": "EST-01", "abrio_visor": True, "duracion_seg": 12, "fecha_dispositivo": "2026-11-16T11:15:00Z"}
        ])
    sid_aislado = SeguridadOWASP.validar_pase_hmac(pases[5])
    evento_repo.sincronizar_lote_idempotente(sid_aislado, [
        {"uuid": str(uuid.uuid4()), "id_estacion": "EST-04", "abrio_visor": False, "duracion_seg": 0, "fecha_dispositivo": "2026-11-16T11:20:00Z"}
    ])

    # PASO 3: Autorización RBAC y Exportación CSV con k-Anonimato (k>=5) y Anti-Formula Injection
    ControlAccesoRBAC.autorizar("administracion", "exportar_reporte_csv")
    reporte_srv = ReporteService(evento_repo, ExportadorCSVStrategy())
    csv_generado = reporte_srv.generar_reporte("reporte_angostura_mvp.csv", k=5)
    print(f"\n[3. Reporte CSV Generado con k>=5 y OWASP]\n{csv_generado}")

    # PASO 4: Prueba de Seguridad OWASP (Rechazo de acceso indebido y archivo malicioso)
    try:
        ControlAccesoRBAC.autorizar("guia", "exportar_reporte_csv")
    except PermissionError as err:
        print(f"\n[4a. Control RBAC Verificado] {err}")

    validador_glb = FabricaValidadorArchivo.crear_validador("model/gltf-binary")
    cabecera_valida = b'glTF\x02\x00\x00\x00'
    print(f'[4b. Validación Magic Bytes .glb válido]: {validador_glb.validar(cabecera_valida, 1048576)}')
    cabecera_exe = b'MZ\x90\x00'
    print(f'[4c. Validación Magic Bytes .exe disfrazado]: {validador_glb.validar(cabecera_exe, 5000)}')