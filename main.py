from fastapi import FastAPI, HTTPException, status, Depends
from fastapi.security import OAuth2PasswordRequestForm
from auth_oauth2 import (
    OPERADORES_DB,
    verificar_contrasena,
    crear_token,
    obtener_operador_actual,
    Operador,
    EXPIRACION_MINUTOS,
)
from datetime import timedelta

app = FastAPI(
    title="CargoTrack API",
    description="API de seguimiento de envios de CargoTrack",
    version="1.0.0",
)

@app.get("/", tags=["General"])
def raiz():
    return {"mensaje": "API CargoTrack activa", "version": "1.0.0"}


@app.post("/token", tags=["Autenticacion"])
async def login(form: OAuth2PasswordRequestForm = Depends()):
    """
    Recibe username y password, retorna un JWT si las credenciales son validas.
    
    Usuarios de prueba:
    - op_martinez / operador123  (rol: operador)
    - sup_gomez / supervisor456  (rol: supervisor)
    - op_inactivo / clave789     (inactivo → debe ser rechazado con 400)
    """
    datos_op = OPERADORES_DB.get(form.username)
    if not datos_op or not verificar_contrasena(
        form.password, datos_op["hashed_password"]
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales incorrectas",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = crear_token(
        datos={"sub": datos_op["username"], "rol": datos_op["rol"]},
        delta=timedelta(minutes=EXPIRACION_MINUTOS),
    )
    return {"access_token": token, "token_type": "bearer"}


@app.get("/operador/perfil", tags=["Operadores"])
async def mi_perfil(operador: Operador = Depends(obtener_operador_actual)):
    """
    Accesible para cualquier operador autenticado y activo.
    Retorna el perfil del operador que realiza la solicitud.
    """
    return {
        "username": operador.username,
        "nombre": operador.nombre_completo,
        "rol": operador.rol,
    }


@app.get("/envios/activos", tags=["Envios"])
async def listar_envios(operador: Operador = Depends(obtener_operador_actual)):
    """
    Accesible para cualquier operador autenticado y activo.
    Lista los envios activos del sistema.
    """
    return {
        "solicitado_por": operador.username,
        "envios": [
            {"id": "ENV-001", "destino": "Bogota", "estado": "En transito"},
            {"id": "ENV-002", "destino": "Medellin", "estado": "Entregado"},
            {"id": "ENV-003", "destino": "Cali", "estado": "Pendiente"},
        ],
    }


@app.delete("/envios/{envio_id}", tags=["Envios"])
async def cancelar_envio(
    envio_id: str,
    operador: Operador = Depends(obtener_operador_actual),
):
    """
    Solo accesible para supervisores.
    Cancela el envio con el ID especificado.
    
    TODO 5 RESUELTO: Verifica que el rol sea 'supervisor'.
    Si es 'operador', retorna 403 Forbidden.
    """
    if operador.rol != "supervisor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado: solo los supervisores pueden cancelar envios",
        )
    return {
        "mensaje": f"Envio {envio_id} cancelado exitosamente",
        "cancelado_por": operador.username,
        "rol": operador.rol,
    }


@app.get("/admin/operadores", tags=["Administracion"])
async def listar_operadores(
    operador: Operador = Depends(obtener_operador_actual),
):
    """
    Solo accesible para supervisores.
    Lista todos los operadores registrados (sin exponer hashed_password).
    
    TODO 6 RESUELTO: Restringe el acceso a supervisores y
    retorna la lista sin incluir hashed_password.
    """
    if operador.rol != "supervisor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceso denegado: solo los supervisores pueden ver la lista de operadores",
        )

    # Filtrar hashed_password antes de retornar
    operadores_seguros = [
        {k: v for k, v in datos.items() if k != "hashed_password"}
        for datos in OPERADORES_DB.values()
    ]
    return {
        "solicitado_por": operador.username,
        "total": len(operadores_seguros),
        "operadores": operadores_seguros,
    }