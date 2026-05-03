from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel
from datetime import datetime, timedelta
from typing import Optional

SECRET_KEY = "cargotrack-clave-secreta-no-usar-en-produccion"
ALGORITHM = "HS256"
EXPIRACION_MINUTOS = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

class Operador(BaseModel):
    username: str
    nombre_completo: str
    rol: str
    activo: bool

OPERADORES_DB = {
    "op_martinez": {
        "username": "op_martinez",
        "nombre_completo": "Laura Martinez",
        "hashed_password": pwd_context.hash("operador123"),
        "rol": "operador",
        "activo": True,
    },
    "sup_gomez": {
        "username": "sup_gomez",
        "nombre_completo": "Carlos Gomez",
        "hashed_password": pwd_context.hash("supervisor456"),
        "rol": "supervisor",
        "activo": True,
    },
    "op_inactivo": {
        "username": "op_inactivo",
        "nombre_completo": "Pedro Inactivo",
        "hashed_password": pwd_context.hash("clave789"),
        "rol": "operador",
        "activo": False,
    },
}

def verificar_contrasena(plana: str, hasheada: str) -> bool:
    return pwd_context.verify(plana, hasheada)

def crear_token(datos: dict, delta: Optional[timedelta] = None) -> str:
    copia = datos.copy()
    expiracion = datetime.utcnow() + (delta if delta else timedelta(minutes=15))
    copia.update({"exp": expiracion})
    return jwt.encode(copia, SECRET_KEY, algorithm=ALGORITHM)

async def obtener_operador_actual(token: str = Depends(oauth2_scheme)) -> Operador:
    excepcion = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token invalido o expirado",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise excepcion
    except JWTError:
        raise excepcion

    datos_op = OPERADORES_DB.get(username)
    if datos_op is None:
        raise excepcion

    if not datos_op["activo"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El operador esta inactivo y no puede acceder al sistema",
        )

    return Operador(
        username=datos_op["username"],
        nombre_completo=datos_op["nombre_completo"],
        rol=datos_op["rol"],
        activo=datos_op["activo"],
    )
