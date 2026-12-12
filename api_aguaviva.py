import os
import json
import uuid
import hmac
import hashlib
import secrets
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional

from fastapi import FastAPI, HTTPException, Header, Depends, UploadFile, File, Request, Response, status
from fastapi.responses import PlainTextResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# Importación directa del núcleo Core MVP sin reescribir ni alterar su lógica de negocio
from prototipo_aguaviva_mvp import (
    ConexionSQLiteSingleton,
    SeguridadOWASP,
    SesionRepository,
    EventoRepository,
    ExportadorCSVStrategy,
    ReporteService,
    FabricaValidadorArchivo,
    ControlAccesoRBAC,
    HMAC_SECRET_KEY,
)

# =====================================================================
# INICIALIZACIÓN DE APLICACIÓN Y PERSISTENCIA SQLITE WAL
# =====================================================================
DB_PATH = os.environ.get("AGUAVIVA_DB_PATH", "aguaviva_mvp.db")
STATIC_DIR = Path("static")
MODELOS_DIR = STATIC_DIR / "modelos"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
MODELOS_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(
    title="Agua Viva AR - API REST & PWA Gateway",
    description="Monolito modular Offline-First para el Centro de Visitantes Angostura (Colbún S.A.)",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url=None,
)

db = ConexionSQLiteSingleton(DB_PATH)
db.inicializar_esquema()
sesion_repo = SesionRepository(db)
evento_repo = EventoRepository(db)


def inicializar_usuarios_base() -> None:
    """Crea cuentas operativas por defecto para cada rol RBAC si la tabla está vacía."""
    cursor = db.conn.cursor()
    cursor.execute("SELECT COUNT(*) AS total FROM USUARIO;")
    if cursor.fetchone()["total"] == 0:
        usuarios_iniciales = [
            ("guia_angostura", "GuiaAngostura2026!", "guia"),
            ("coord_angostura", "CoordAngostura2026!", "coordinacion"),
            ("admin_angostura", "AdminAngostura2026!", "administracion"),
            ("ti_angostura", "TiAngostura2026!", "ti"),
        ]
        for username, plain_pwd, rol in usuarios_iniciales:
            pwd_hash = SeguridadOWASP.hash_password_pbkf2(plain_pwd)
            cursor.execute(
                "INSERT INTO USUARIO (username, password_hash, rol) VALUES (?, ?, ?);",
                (username, pwd_hash, rol),
            )
        db.conn.commit()


def registrar_auditoria(actor: str, accion: str, detalle: str) -> None:
    """Registra eventos críticos de seguridad, administración y supresión ARCO+."""
    cursor = db.conn.cursor()
    cursor.execute(
        "INSERT INTO AUDITORIA (actor, accion, detalle, fecha_utc) VALUES (?, ?, ?, ?);",
        (
            SeguridadOWASP.sanitizar_xss(actor),
            SeguridadOWASP.sanitizar_xss(accion),
            SeguridadOWASP.sanitizar_xss(detalle),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    db.conn.commit()


inicializar_usuarios_base()

# =====================================================================
# MIDDLEWARE DE CABECERAS DE SEGURIDAD OWASP TOP 10 (RNF-08)
# =====================================================================
@app.middleware("http")
async def agregar_cabeceras_seguridad(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(self)"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "worker-src 'self'; "
        "frame-ancestors 'none';"
    )
    return response


# =====================================================================
# MODELOS DE DATOS PYDANTIC (VALIDACIÓN DE CONTRATOS REST)
# =====================================================================
class EnrolamientoRequest(BaseModel):
    acepta_camara: bool = Field(default=True, description="Consentimiento granular cámara WebAR")
    rango_etario: str = Field(default="Prefiero no indicar", max_length=40)
    tamano_grupo: int = Field(default=1, ge=1, le=60)


class EnrolamientoResponse(BaseModel):
    pase_token: str
    vigencia_horas: int = 24
    consent_version: str = "v1.0-2026"


class EventoOfflineItem(BaseModel):
    uuid: str = Field(..., description="Clave primaria UUID v4 generada en cliente")
    id_estacion: str = Field(..., pattern=r"^EST-0[1-7]$")
    abrio_visor: bool
    duracion_seg: int = Field(..., ge=0, le=3600)
    fecha_dispositivo: str


class SyncLoteRequest(BaseModel):
    pase_token: str
    eventos: List[EventoOfflineItem] = Field(..., max_length=500)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=12, max_length=128)


class SupresionRequest(BaseModel):
    pase_token: str = Field(..., description="Pase QR presentado por el titular para derecho ARCO+")
    motivo: str = Field(default="Solicitud titular Ley 21.719", max_length=120)


# =====================================================================
# UTILIDADES DE TOKEN ADMINISTRATIVO FIRMADO (STATELESS HMAC-SHA256)
# =====================================================================
def emitir_token_admin(username: str, rol: str) -> str:
    expira = (datetime.now(timezone.utc) + timedelta(hours=8)).isoformat()
    payload = f"ADMIN|{username}|{rol}|{expira}".encode("utf-8")
    firma = hmac.new(HMAC_SECRET_KEY, payload, hashlib.sha256).hexdigest()
    return f"ADMIN|{username}|{rol}|{expira}|{firma}"


def obtener_usuario_actual(authorization: Optional[str] = Header(None)) -> Dict[str, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de autenticación requerido (Bearer).",
        )
    token = authorization.removeprefix("Bearer ").strip()
    partes = token.split("|")
    if len(partes) != 5 or partes[0] != "ADMIN":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Formato de token inválido.")

    _, username, rol, expira, firma_recibida = partes
    payload = f"ADMIN|{username}|{rol}|{expira}".encode("utf-8")
    firma_esperada = hmac.new(HMAC_SECRET_KEY, payload, hashlib.sha256).hexdigest()

    if not hmac.compare_digest(firma_recibida, firma_esperada):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Firma de token inválida.")
    if datetime.now(timezone.utc) > datetime.fromisoformat(expira):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sesión expirada.")

    return {"username": username, "rol": rol}


def exigir_permiso(permiso: str):
    def _dependencia(usuario: Dict[str, str] = Depends(obtener_usuario_actual)) -> Dict[str, str]:
        try:
            ControlAccesoRBAC.autorizar(usuario["rol"], permiso)
        except PermissionError as exc:
            registrar_auditoria(usuario["username"], "ACCESO_DENEGADO_RBAC", str(exc))
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
        return usuario

    return _dependencia


# =====================================================================
# ENDPOINTS PÚBLICOS / VISITANTE (OPERACIÓN OFFLINE-FIRST Y SYNC)
# =====================================================================
@app.get("/api/v1/health", tags=["Sistema"])
def health_check() -> Dict[str, Any]:
    cursor = db.conn.cursor()
    cursor.execute("PRAGMA journal_mode;")
    modo_wal = cursor.fetchone()[0]
    return {
        "status": "ok",
        "proyecto": "Agua Viva AR - Colbún S.A.",
        "sqlite_journal_mode": modo_wal,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/v1/pases", response_model=EnrolamientoResponse, status_code=201, tags=["Visitante"])
def crear_pase_anonimo(datos: EnrolamientoRequest) -> EnrolamientoResponse:
    """RF-05 & RF-06: Emite pase QR anónimo firmado con HMAC-SHA256 sin datos personales."""
    try:
        pase_token = sesion_repo.crear_sesion_anonima(
            acepta_camara=datos.acepta_camara,
            rango_etario=datos.rango_etario,
            tamano_grupo=datos.tamano_grupo,
        )
        return EnrolamientoResponse(pase_token=pase_token)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@app.get("/api/v1/paquete/vigente", tags=["Visitante"])
def obtener_paquete_offline() -> Dict[str, Any]:
    """RF-01: Entrega catálogo de estaciones y hashes SHA-256 para precarga SW <= 30 MB."""
    cursor = db.conn.cursor()
    cursor.execute("SELECT id_estacion, nombre, nombre_mapudungun, tiene_ar FROM ESTACION ORDER BY id_estacion;")
    estaciones = []
    total_bytes = 0

    for row in cursor.fetchall():
        id_est = row["id_estacion"]
        nombre_archivo = f"{id_est.lower()}.glb"
        ruta_glb = MODELOS_DIR / nombre_archivo
        sha256_hash = None
        tamano = 0

        if ruta_glb.exists():
            contenido = ruta_glb.read_bytes()
            tamano = len(contenido)
            total_bytes += tamano
            sha256_hash = hashlib.sha256(contenido).hexdigest()

        estaciones.append({
            "id_estacion": id_est,
            "nombre": row["nombre"],
            "nombre_mapudungun": row["nombre_mapudungun"],
            "tiene_ar": bool(row["tiene_ar"]),
            "modelo_url": f"/static/modelos/{nombre_archivo}",
            "modelo_disponible": ruta_glb.exists(),
            "tamano_bytes": tamano,
            "sha256": sha256_hash,
        })

    return {
        "version_paquete": "2026.11.1",
        "limite_maximo_bytes": 31_457_280,  # 30 MB estrictos (RNF-01)
        "tamano_total_bytes": total_bytes,
        "estaciones": estaciones,
    }


@app.post("/api/v1/sync", tags=["Visitante"])
def sincronizar_eventos_offline(payload: SyncLoteRequest) -> Dict[str, Any]:
    """RF-02, RF-08 & RNF-09: Verifica firma HMAC y ejecuta sincronización idempotente UUID v4."""
    try:
        id_sesion = SeguridadOWASP.validar_pase_hmac(payload.pase_token)
    except PermissionError as exc:
        registrar_auditoria("VISITANTE_ANONIMO", "PASE_HMAC_INVALIDO", str(exc))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))

    # Verificar que la sesión exista en BD y no haya sido suprimida por ARCO+
    token_hash = hashlib.sha256(payload.pase_token.encode("utf-8")).hexdigest()
    cursor = db.conn.cursor()
    cursor.execute("SELECT id_sesion FROM SESION WHERE id_sesion = ? AND token_hash = ?;", (id_sesion, token_hash))
    if cursor.fetchone() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sesión no encontrada o suprimida.")

    lote_dicts = [ev.model_dump() for ev in payload.eventos]
    try:
        resultado = evento_repo.sincronizar_lote_idempotente(id_sesion, lote_dicts)
        return {
            "estado": "sincronizado",
            "id_sesion": id_sesion,
            "aceptados": resultado["aceptados"],
            "duplicados_ignorados": resultado["duplicados_ignorados"],
        }
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

@app.get("/sw.js")
async def servir_service_worker():
    return FileResponse(
        "static/sw.js",
        media_type="application/javascript",
        headers={
            "Service-Worker-Allowed": "/",
            "Cache-Control": "no-cache"
        },
    )

# =====================================================================
# ENDPOINTS DE AUTENTICACIÓN Y PANEL ADMINISTRATIVO (RBAC OWASP)
# =====================================================================
@app.post("/api/v1/auth/login", tags=["Autenticación"])
def login_administrativo(credenciales: LoginRequest) -> Dict[str, Any]:
    """RF-10 & OWASP A07: Verificación PBKDF2-SHA256 y bloqueo 15 min tras 5 intentos fallidos."""
    cursor = db.conn.cursor()
    cursor.execute(
        "SELECT id_usuario, username, password_hash, rol, intentos_fallidos, bloqueado_hasta FROM USUARIO WHERE username = ?;",
        (credenciales.username.strip(),),
    )
    usuario = cursor.fetchone()
    if usuario is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenciales inválidas.")

    ahora = datetime.now(timezone.utc)
    if usuario["bloqueado_hasta"]:
        bloqueo_dt = datetime.fromisoformat(usuario["bloqueado_hasta"])
        if ahora < bloqueo_dt:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Cuenta bloqueada temporalmente por intentos fallidos (15 minutos).",
            )

    if not SeguridadOWASP.verificar_password(credenciales.password, usuario["password_hash"]):
        nuevos_intentos = usuario["intentos_fallidos"] + 1
        bloqueado_hasta = (ahora + timedelta(minutes=15)).isoformat() if nuevos_intentos >= 5 else None
        cursor.execute(
            "UPDATE USUARIO SET intentos_fallidos = ?, bloqueado_hasta = ? WHERE id_usuario = ?;",
            (nuevos_intentos, bloqueado_hasta, usuario["id_usuario"]),
        )
        db.conn.commit()
        registrar_auditoria(usuario["username"], "LOGIN_FALLIDO", f"Intento #{nuevos_intentos}")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenciales inválidas.")

    # Reiniciar contador al autenticar correctamente
    cursor.execute(
        "UPDATE USUARIO SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE id_usuario = ?;",
        (usuario["id_usuario"],),
    )
    db.conn.commit()
    registrar_auditoria(usuario["username"], "LOGIN_EXITOSO", f"Rol: {usuario['rol']}")

    return {
        "access_token": emitir_token_admin(usuario["username"], usuario["rol"]),
        "token_type": "bearer",
        "username": usuario["username"],
        "rol": usuario["rol"],
    }


@app.get("/api/v1/reportes/metricas", tags=["Administración"])
def obtener_metricas_dashboard(
    k: int = 5,
    usuario: Dict[str, str] = Depends(exigir_permiso("ver_dashboard")),
) -> Dict[str, Any]:
    """RF-15: Retorna métricas consolidadas garantizando k-anonimato (k >= 5)."""
    umbral_seguro = max(5, k)  # Jamás permite bajar de k=5 (Ley 21.719)
    datos = evento_repo.obtener_metricas_con_umbral_k(k=umbral_seguro)
    return {
        "k_anonimato_aplicado": umbral_seguro,
        "metricas": datos,
    }


@app.get("/api/v1/reportes/csv", response_class=PlainTextResponse, tags=["Administración"])
def exportar_reporte_csv(
    usuario: Dict[str, str] = Depends(exigir_permiso("exportar_reporte_csv")),
) -> PlainTextResponse:
    """RF-03 & TC-SEG-03: Exporta CSV con k >= 5 y neutralización anti-inyección de fórmulas."""
    ruta_temporal = f"reporte_angostura_{uuid.uuid4().hex[:8]}.csv"
    try:
        servicio = ReporteService(evento_repo, ExportadorCSVStrategy())
        contenido_csv = servicio.generar_reporte(ruta_temporal, k=5)
        registrar_auditoria(usuario["username"], "EXPORTAR_CSV", "Descarga de reporte consolidado k>=5")
        return PlainTextResponse(
            content=contenido_csv,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="reporte_aguaviva_angostura.csv"'},
        )
    finally:
        if os.path.exists(ruta_temporal):
            os.remove(ruta_temporal)


@app.post("/api/v1/contenidos/glb", tags=["Coordinación"])
async def subir_modelo_3d_glb(
    id_estacion: str,
    archivo: UploadFile = File(...),
    usuario: Dict[str, str] = Depends(exigir_permiso("subir_contenido_ar")),
) -> Dict[str, Any]:
    """RF-04 & TC-SEG-04: Valida magic bytes b'glTF' y tamaño <= 25 MB usando Factory Method."""
    if id_estacion not in {"EST-01", "EST-02", "EST-03", "EST-04", "EST-05", "EST-07"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Identificador de estación inválido.")

    contenido = await archivo.read()
    try:
        validador = FabricaValidadorArchivo.crear_validador(archivo.content_type or "")
    except ValueError as exc:
        registrar_auditoria(usuario["username"], "RECHAZO_MIME_GLB", str(exc))
        raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail=str(exc))

    if not validador.validar(contenido[:8], len(contenido)):
        registrar_auditoria(
            usuario["username"],
            "RECHAZO_MAGIC_BYTES_GLB",
            f"Archivo rechazado en {id_estacion} ({len(contenido)} bytes)",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Archivo inválido: debe poseer magic bytes b'glTF' y pesar <= 25 MB.",
        )

    destino = MODELOS_DIR / f"{id_estacion.lower()}.glb"
    destino.write_bytes(contenido)
    sha256_hash = hashlib.sha256(contenido).hexdigest()
    registrar_auditoria(usuario["username"], "ACTUALIZAR_GLB", f"{id_estacion} actualizado ({sha256_hash[:12]})")

    return {
        "estado": "actualizado",
        "id_estacion": id_estacion,
        "tamano_bytes": len(contenido),
        "sha256": sha256_hash,
    }


@app.delete("/api/v1/ti/supresion", tags=["TI y Privacidad"])
def ejecutar_supresion_arco(
    solicitud: SupresionRequest,
    usuario: Dict[str, str] = Depends(exigir_permiso("suprimir_datos")),
) -> Dict[str, Any]:
    """RNF-11 & Ley 21.719: Supresión en cascada (ON DELETE CASCADE) del pase QR."""
    token_hash = hashlib.sha256(solicitud.pase_token.encode("utf-8")).hexdigest()
    cursor = db.conn.cursor()
    cursor.execute("DELETE FROM SESION WHERE token_hash = ?;", (token_hash,))
    eliminados = cursor.rowcount
    db.conn.commit()

    if eliminados == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No existe sesión asociada al pase QR.")

    registrar_auditoria(
        usuario["username"],
        "SUPRESION_ARCO_CASCADE",
        f"Sesión y eventos eliminados en cascada. Motivo: {solicitud.motivo}",
    )
    return {
        "estado": "suprimido",
        "sesiones_eliminadas": eliminados,
        "normativa": "Ley N° 21.719 (Derecho de Supresión)",
    }


@app.get("/api/v1/ti/auditoria", tags=["TI y Privacidad"])
def consultar_auditoria(
    limite: int = 50,
    usuario: Dict[str, str] = Depends(exigir_permiso("ver_auditoria")),
) -> List[Dict[str, Any]]:
    cursor = db.conn.cursor()
    cursor.execute(
        "SELECT id_auditoria, actor, accion, detalle, fecha_utc FROM AUDITORIA ORDER BY id_auditoria DESC LIMIT ?;",
        (min(max(1, limite), 200),),
    )
    return [dict(row) for row in cursor.fetchall()]


# =====================================================================
# SERVICIO DE ARCHIVOS ESTÁTICOS DE LA PWA OFFLINE-FIRST
# =====================================================================
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def servir_pwa_principal():
    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(index_path)
    return {
        "mensaje": "Backend Agua Viva AR operativo. Monte los archivos de la PWA en /static/index.html",
        "documentacion_api": "/api/docs",
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api_aguaviva:app", host="0.0.0.0", port=8000, reload=False)
