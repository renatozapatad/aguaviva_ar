import os
import sys
import uuid
import inspect
import sqlite3
import hashlib
import traceback

try:
    import pytest
except ImportError:
    class _PytestShim:
        @staticmethod
        def fixture(*args, **kwargs):
            def decorator(fn):
                return fn
            return decorator

        class raises:
            def __init__(self, exc_type, match=None):
                self.exc_type = exc_type
                self.match = match

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_val, tb):
                if exc_type is None:
                    raise AssertionError(f"Se esperaba excepcion {self.exc_type.__name__}")
                if not issubclass(exc_type, self.exc_type):
                    return False
                if self.match and self.match not in str(exc_val):
                    raise AssertionError(f"'{self.match}' no coincide con '{exc_val}'")
                return True

    pytest = _PytestShim()

from fastapi.testclient import TestClient

TEST_DB_FILE = "test_aguaviva_qa.db"
for path_item in (TEST_DB_FILE, TEST_DB_FILE + "-wal", TEST_DB_FILE + "-shm"):
    if os.path.exists(path_item):
        os.remove(path_item)

os.environ["AGUAVIVA_DB_PATH"] = TEST_DB_FILE

import api_aguaviva
from prototipo_aguaviva_mvp import (
    SeguridadOWASP,
    ExportadorCSVStrategy,
    FabricaValidadorArchivo,
)

client = TestClient(api_aguaviva.app)


@pytest.fixture(autouse=True)
def limpiar_estado_bd():
    """Aisla cada caso de prueba manteniendo SQLite en modo WAL."""
    cursor = api_aguaviva.db.conn.cursor()
    cursor.execute("DELETE FROM EVENTO;")
    cursor.execute("DELETE FROM SESION;")
    cursor.execute("DELETE FROM AUDITORIA;")
    cursor.execute("DELETE FROM USUARIO;")
    api_aguaviva.db.conn.commit()
    api_aguaviva.inicializar_usuarios_base()
    yield
    for glb_test in api_aguaviva.MODELOS_DIR.glob("est-*.glb"):
        glb_test.unlink(missing_ok=True)


def obtener_token_rol(username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, f"Fallo login para {username}: {resp.text}"
    return resp.json()["access_token"]


def test_tc_fun_01_emision_y_validacion_pase_hmac_sin_pii():
    """TC-FUN-01 (REQ-001 / US-102): Emite pase QR HMAC-SHA256 (24h) y guarda solo token_hash."""
    resp = client.post(
        "/api/v1/pases",
        json={"acepta_camara": True, "rango_etario": "Escolar", "tamano_grupo": 28},
    )
    assert resp.status_code == 201
    data = resp.json()
    pase_token = data["pase_token"]
    assert data["vigencia_horas"] == 24
    assert len(pase_token.split("|")) == 3

    id_sesion = SeguridadOWASP.validar_pase_hmac(pase_token)
    assert uuid.UUID(id_sesion, version=4)

    token_hash_esperado = hashlib.sha256(pase_token.encode("utf-8")).hexdigest()
    cursor = api_aguaviva.db.conn.cursor()
    cursor.execute("SELECT id_sesion, token_hash, tamano_grupo FROM SESION WHERE id_sesion = ?;", (id_sesion,))
    fila = cursor.fetchone()
    assert fila is not None
    assert fila["token_hash"] == token_hash_esperado
    assert fila["token_hash"] != pase_token
    assert fila["tamano_grupo"] == 28

    pase_adulterado = pase_token[:-1] + ("0" if pase_token[-1] != "0" else "1")
    with pytest.raises(PermissionError, match="adulterada"):
        SeguridadOWASP.validar_pase_hmac(pase_adulterado)


def test_tc_fun_02_diferenciacion_transito_vs_interaccion():
    """TC-FUN-02 (REQ-005 / US-201): Clasifica < 5s como 'transito' y >= 5s como 'interaccion'."""
    pase = client.post("/api/v1/pases", json={"acepta_camara": True, "tamano_grupo": 1}).json()["pase_token"]
    id_sesion = SeguridadOWASP.validar_pase_hmac(pase)

    u_qr_solo = str(uuid.uuid4())
    u_visor_corto = str(uuid.uuid4())
    u_visor_exacto_5s = str(uuid.uuid4())
    u_visor_largo = str(uuid.uuid4())

    lote = [
        {"uuid": u_qr_solo, "id_estacion": "EST-01", "abrio_visor": False, "duracion_seg": 10, "fecha_dispositivo": "2026-12-08T10:00:00Z"},
        {"uuid": u_visor_corto, "id_estacion": "EST-02", "abrio_visor": True, "duracion_seg": 4, "fecha_dispositivo": "2026-12-08T10:01:00Z"},
        {"uuid": u_visor_exacto_5s, "id_estacion": "EST-03", "abrio_visor": True, "duracion_seg": 5, "fecha_dispositivo": "2026-12-08T10:02:00Z"},
        {"uuid": u_visor_largo, "id_estacion": "EST-05", "abrio_visor": True, "duracion_seg": 25, "fecha_dispositivo": "2026-12-08T10:03:00Z"},
    ]

    resp = client.post("/api/v1/sync", json={"pase_token": pase, "eventos": lote})
    assert resp.status_code == 200
    assert resp.json()["aceptados"] == 4

    cursor = api_aguaviva.db.conn.cursor()
    cursor.execute("SELECT uuid, tipo_evento FROM EVENTO WHERE id_sesion = ?;", (id_sesion,))
    clasificaciones = {row["uuid"]: row["tipo_evento"] for row in cursor.fetchall()}

    assert clasificaciones[u_qr_solo] == "transito"
    assert clasificaciones[u_visor_corto] == "transito"
    assert clasificaciones[u_visor_exacto_5s] == "interaccion"
    assert clasificaciones[u_visor_largo] == "interaccion"


def test_tc_off_02_y_03_paquete_offline_limite_30mb_y_sha256():
    """TC-OFF-02 & TC-OFF-03 (REQ-003 / US-101): Verifica manifiesto <= 30 MB y huella SHA-256."""
    token_coord = obtener_token_rol("coord_angostura", "CoordAngostura2026!")
    glb_valido = b"glTF" + b"\x02\x00\x00\x00" + (b"\x00" * 1024)
    hash_esperado = hashlib.sha256(glb_valido).hexdigest()

    up = client.post(
        "/api/v1/contenidos/glb?id_estacion=EST-01",
        headers={"Authorization": f"Bearer {token_coord}"},
        files={"archivo": ("tunel.glb", glb_valido, "model/gltf-binary")},
    )
    assert up.status_code == 200

    resp = client.get("/api/v1/paquete/vigente")
    assert resp.status_code == 200
    paquete = resp.json()

    assert paquete["limite_maximo_bytes"] == 31_457_280
    assert paquete["tamano_total_bytes"] <= paquete["limite_maximo_bytes"]

    est01 = next(e for e in paquete["estaciones"] if e["id_estacion"] == "EST-01")
    assert est01["modelo_disponible"] is True
    assert est01["sha256"] == hash_esperado


def test_tc_syn_01_a_04_sincronizacion_idempotente_wal_y_atomicidad():
    """TC-SYN-01..04 (REQ-006 / US-202): SQLite WAL, 200 eventos, 0 duplicados y rollback ACID."""
    health = client.get("/api/v1/health").json()
    assert health["sqlite_journal_mode"].lower() == "wal"

    pase = client.post("/api/v1/pases", json={"acepta_camara": True, "tamano_grupo": 15}).json()["pase_token"]

    lote_200 = [
        {
            "uuid": str(uuid.uuid4()),
            "id_estacion": "EST-01",
            "abrio_visor": i % 2 == 0,
            "duracion_seg": 8 if i % 2 == 0 else 2,
            "fecha_dispositivo": "2026-12-08T11:30:00Z",
        }
        for i in range(200)
    ]

    r1 = client.post("/api/v1/sync", json={"pase_token": pase, "eventos": lote_200})
    assert r1.status_code == 200
    assert r1.json()["aceptados"] == 200
    assert r1.json()["duplicados_ignorados"] == 0

    r2 = client.post("/api/v1/sync", json={"pase_token": pase, "eventos": lote_200})
    assert r2.status_code == 200
    assert r2.json()["aceptados"] == 0
    assert r2.json()["duplicados_ignorados"] == 200

    uuid_nuevo_valido = str(uuid.uuid4())
    lote_corrupto = [
        {"uuid": uuid_nuevo_valido, "id_estacion": "EST-02", "abrio_visor": True, "duracion_seg": 10, "fecha_dispositivo": "2026-12-08T11:35:00Z"},
        {"uuid": "no-es-un-uuid-v4", "id_estacion": "EST-02", "abrio_visor": True, "duracion_seg": 10, "fecha_dispositivo": "2026-12-08T11:35:05Z"},
    ]
    r_err = client.post("/api/v1/sync", json={"pase_token": pase, "eventos": lote_corrupto})
    assert r_err.status_code == 400

    cursor = api_aguaviva.db.conn.cursor()
    cursor.execute("SELECT COUNT(*) AS total FROM EVENTO;")
    assert cursor.fetchone()["total"] == 200


def test_tc_pri_01_minimizacion_pii_consentimiento_y_sanitizacion_xss():
    """TC-PRI-01 (REQ-002 / Ley 21.719): 0 columnas PII, modo sin camara y limpieza XSS."""
    cursor = api_aguaviva.db.conn.cursor()
    cursor.execute("PRAGMA table_info(SESION);")
    columnas_sesion = {row["name"].lower() for row in cursor.fetchall()}
    for campo_prohibido in {"nombre", "rut", "correo", "email", "telefono", "gps", "foto", "video"}:
        assert campo_prohibido not in columnas_sesion

    resp = client.post(
        "/api/v1/pases",
        json={
            "acepta_camara": False,
            "rango_etario": "<script>alert('xss')</script>Escolar",
            "tamano_grupo": 1,
        },
    )
    assert resp.status_code == 201
    id_sesion = SeguridadOWASP.validar_pase_hmac(resp.json()["pase_token"])

    cursor.execute("SELECT acepta_camara, rango_etario FROM SESION WHERE id_sesion = ?;", (id_sesion,))
    fila = cursor.fetchone()
    assert fila["acepta_camara"] == 0
    assert "<script>" not in fila["rango_etario"]
    assert "Escolar" in fila["rango_etario"]


def test_tc_pri_02_k_anonimato_estricto_k_mayor_igual_5():
    """TC-PRI-02 (REQ-008 / Ley 21.719): Oculta estaciones con n < 5 bajo 'Otros (n < 5)'."""
    for _ in range(5):
        pase = client.post("/api/v1/pases", json={"acepta_camara": True, "tamano_grupo": 1}).json()["pase_token"]
        client.post(
            "/api/v1/sync",
            json={
                "pase_token": pase,
                "eventos": [{"uuid": str(uuid.uuid4()), "id_estacion": "EST-01", "abrio_visor": True, "duracion_seg": 15, "fecha_dispositivo": "2026-12-08T12:00:00Z"}],
            },
        )

    for _ in range(2):
        pase = client.post("/api/v1/pases", json={"acepta_camara": True, "tamano_grupo": 1}).json()["pase_token"]
        client.post(
            "/api/v1/sync",
            json={
                "pase_token": pase,
                "eventos": [{"uuid": str(uuid.uuid4()), "id_estacion": "EST-04", "abrio_visor": False, "duracion_seg": 1, "fecha_dispositivo": "2026-12-08T12:05:00Z"}],
            },
        )

    token_admin = obtener_token_rol("admin_angostura", "AdminAngostura2026!")

    resp = client.get("/api/v1/reportes/metricas?k=1", headers={"Authorization": f"Bearer {token_admin}"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["k_anonimato_aplicado"] == 5

    estaciones_reportadas = {m["estacion"]: m for m in body["metricas"]}
    assert "Túnel de Agua" in estaciones_reportadas
    assert estaciones_reportadas["Túnel de Agua"]["sesiones"] == 5
    assert "Historia Local" not in estaciones_reportadas

    grupo_otros = next((k for k in estaciones_reportadas if k.startswith("Otros (n < 5")), None)
    assert grupo_otros is not None
    assert estaciones_reportadas[grupo_otros]["sesiones"] == 2


def test_tc_pri_03_derecho_supresion_arco_en_cascada():
    """TC-PRI-03 (REQ-013 / Ley 21.719): Elimina SESION y EVENTO en cascada y registra AUDITORIA."""
    pase = client.post("/api/v1/pases", json={"acepta_camara": True, "tamano_grupo": 3}).json()["pase_token"]
    id_sesion = SeguridadOWASP.validar_pase_hmac(pase)

    client.post(
        "/api/v1/sync",
        json={
            "pase_token": pase,
            "eventos": [
                {"uuid": str(uuid.uuid4()), "id_estacion": "EST-01", "abrio_visor": True, "duracion_seg": 12, "fecha_dispositivo": "2026-12-08T13:00:00Z"},
                {"uuid": str(uuid.uuid4()), "id_estacion": "EST-02", "abrio_visor": True, "duracion_seg": 9, "fecha_dispositivo": "2026-12-08T13:05:00Z"},
            ],
        },
    )

    token_ti = obtener_token_rol("ti_angostura", "TiAngostura2026!")
    resp_del = client.request(
        "DELETE",
        "/api/v1/ti/supresion",
        headers={"Authorization": f"Bearer {token_ti}"},
        json={"pase_token": pase, "motivo": "Solicitud apoderado colegio"},
    )
    assert resp_del.status_code == 200
    assert resp_del.json()["sesiones_eliminadas"] == 1

    cursor = api_aguaviva.db.conn.cursor()
    cursor.execute("SELECT COUNT(*) AS c FROM SESION WHERE id_sesion = ?;", (id_sesion,))
    assert cursor.fetchone()["c"] == 0
    cursor.execute("SELECT COUNT(*) AS c FROM EVENTO WHERE id_sesion = ?;", (id_sesion,))
    assert cursor.fetchone()["c"] == 0

    audit = client.get("/api/v1/ti/auditoria", headers={"Authorization": f"Bearer {token_ti}"}).json()
    assert any(row["accion"] == "SUPRESION_ARCO_CASCADE" for row in audit)


def test_tc_seg_01_bloqueo_fuerza_bruta_login():
    """TC-SEG-01 (REQ-007 / OWASP A07): Bloquea cuenta 15 min (HTTP 423) tras 5 fallos."""
    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"username": "admin_angostura", "password": "ClaveIncorrecta123!"})
        assert r.status_code == 401

    r_bloqueado = client.post("/api/v1/auth/login", json={"username": "admin_angostura", "password": "AdminAngostura2026!"})
    assert r_bloqueado.status_code == 423


def test_tc_seg_02_control_acceso_rbac_deny_by_default():
    """TC-SEG-02 (REQ-007 / OWASP A01): Deniega con HTTP 403 acciones fuera del rol."""
    assert client.get("/api/v1/reportes/metricas").status_code == 401

    token_guia = obtener_token_rol("guia_angostura", "GuiaAngostura2026!")
    headers_guia = {"Authorization": f"Bearer {token_guia}"}

    assert client.get("/api/v1/reportes/metricas", headers=headers_guia).status_code == 403
    assert client.get("/api/v1/reportes/csv", headers=headers_guia).status_code == 403
    assert client.post(
        "/api/v1/contenidos/glb?id_estacion=EST-01",
        headers=headers_guia,
        files={"archivo": ("a.glb", b"glTF\x02\x00\x00\x00", "model/gltf-binary")},
    ).status_code == 403
    assert client.request(
        "DELETE",
        "/api/v1/ti/supresion",
        headers=headers_guia,
        json={"pase_token": "x|y|z"},
    ).status_code == 403


def test_tc_seg_03_neutralizacion_csv_formula_injection():
    """TC-SEG-03 (REQ-009 / OWASP Injection): Prefija con comilla simple (=, +, -, @) en CSV."""
    assert ExportadorCSVStrategy.sanitizar_celda_owasp("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert ExportadorCSVStrategy.sanitizar_celda_owasp("+SUM(A1:A5)") == "'+SUM(A1:A5)"
    assert ExportadorCSVStrategy.sanitizar_celda_owasp("-10+20") == "'-10+20"
    assert ExportadorCSVStrategy.sanitizar_celda_owasp("@evil") == "'@evil"
    assert ExportadorCSVStrategy.sanitizar_celda_owasp("Túnel de Agua") == "Túnel de Agua"

    token_admin = obtener_token_rol("admin_angostura", "AdminAngostura2026!")
    resp_csv = client.get("/api/v1/reportes/csv", headers={"Authorization": f"Bearer {token_admin}"})
    assert resp_csv.status_code == 200
    assert "Estacion,Sesiones,Transitos,Interacciones" in resp_csv.text


def test_tc_seg_04_validacion_magic_bytes_glb_y_tamano():
    """TC-SEG-04 (OWASP A04/A08): Acepta magic bytes b'glTF' <= 25 MB y rechaza ejecutables/exceso."""
    token_coord = obtener_token_rol("coord_angostura", "CoordAngostura2026!")
    headers = {"Authorization": f"Bearer {token_coord}"}

    falso_glb = b"MZ\x90\x00\x03\x00\x00\x00" + (b"\x00" * 512)
    r_exe = client.post(
        "/api/v1/contenidos/glb?id_estacion=EST-02",
        headers=headers,
        files={"archivo": ("malware.glb", falso_glb, "model/gltf-binary")},
    )
    assert r_exe.status_code == 400

    r_mime = client.post(
        "/api/v1/contenidos/glb?id_estacion=EST-02",
        headers=headers,
        files={"archivo": ("script.sh", b"#!/bin/bash", "application/x-sh")},
    )
    assert r_mime.status_code == 415

    validador = FabricaValidadorArchivo.crear_validador("model/gltf-binary")
    assert validador.validar(b"glTF\x02\x00\x00\x00", 26_214_401) is False
    assert validador.validar(b"glTF\x02\x00\x00\x00", 26_214_400) is True


def test_tc_seg_05_y_tc_res_01_cabeceras_owasp_e_integridad_respaldo():
    """TC-SEG-05 & TC-RES-01: Cabeceras HTTP de seguridad y respaldo en caliente SQLite WAL."""
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "camera=(self)" in resp.headers["Permissions-Policy"]
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]

    backup_path = "backup_verificacion_qa.db"
    if os.path.exists(backup_path):
        os.remove(backup_path)
    try:
        cursor = api_aguaviva.db.conn.cursor()
        cursor.execute(f"VACUUM INTO '{backup_path}';")
        conn_bk = sqlite3.connect(backup_path)
        check = conn_bk.execute("PRAGMA integrity_check;").fetchone()[0]
        conn_bk.close()
        assert check == "ok"
    finally:
        if os.path.exists(backup_path):
            os.remove(backup_path)


if __name__ == "__main__":
    modulo = sys.modules[__name__]
    pruebas = [(n, f) for n, f in inspect.getmembers(modulo, inspect.isfunction) if n.startswith("test_")]
    aprobadas = 0
    for nombre, fn in pruebas:
        gen = limpiar_estado_bd()
        next(gen)
        try:
            fn()
            print(f"[PASS] {nombre}")
            aprobadas += 1
        except Exception as err:
            print(f"[FAIL] {nombre}: {err}")
            traceback.print_exc()
        finally:
            try:
                next(gen)
            except StopIteration:
                pass
    print(f"\nResumen QA: {aprobadas}/{len(pruebas)} casos aprobados.")
    sys.exit(0 if aprobadas == len(pruebas) else 1)