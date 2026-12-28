# Passgate

Autenticación sin contraseñas con passkeys (WebAuthn/FIDO2), escrita en Go. Un solo binario con su base SQLite y su interfaz.

![Pantalla de la cuenta: passkeys, códigos de recuperación, sesiones y actividad](docs/cuenta.png)

## Ejecutar

```bash
docker compose up
```

O sin Docker: `go run ./cmd/passgate`. En ambos casos abre <http://localhost:8080>. Probado en Chrome. Safari no guarda cookies seguras en `localhost` sin HTTPS.

## Cómo funciona

- El autenticador del usuario genera un par de llaves; el servidor guarda solo la pública.
- El login es una firma sobre un challenge, verificada con esa llave pública.
- La verificación biométrica o el PIN ocurren en el dispositivo; el servidor solo recibe la bandera `UV`, y la exige.
- Cada credencial queda ligada al `rpId`, así que no funciona en otro dominio.

```mermaid
sequenceDiagram
    participant D as Dispositivo
    participant N as Navegador
    participant S as Passgate
    N->>S: POST /api/login/begin
    S-->>N: challenge + cookie de ceremonia
    N->>D: ¿firmas esto para este dominio?
    D-->>N: firma (tras huella, rostro o PIN)
    N->>S: POST /api/login/finish
    Note over S: borra el challenge, comprueba<br/>origen, UV, firma y contador
    S-->>N: cookie de sesión
```

## Seguridad

- Challenges de un solo uso, guardados en el servidor, con expiración de 2 min.
- Credenciales descubribles: el login no pide usuario ni revela quién tiene cuenta.
- Agregar o quitar una passkey y cambiar los códigos requieren step-up con una passkey existente.
- Los códigos de recuperación se guardan con hash, solo permiten registrar una passkey nueva y cierran las demás sesiones.
- Sesiones en el servidor con cookies `HttpOnly`, `Secure`, `SameSite=Strict` y prefijo `__Host-`.
- Rate limiting por IP en la recuperación y en los `begin`.

El [modelo de amenazas](docs/amenazas.md) explica cada ataque considerado, por qué se decidió así y qué queda fuera.

## API

| Ruta | Qué hace |
|---|---|
| `POST /api/register/{begin,finish}` | Crea la cuenta y devuelve los códigos de recuperación |
| `POST /api/login/{begin,finish}` | Entra |
| `POST /api/recovery/{begin,finish}` | Cambia un código por una passkey nueva |
| `POST /api/stepup/{begin,finish}` | Verifica una passkey dentro de la sesión |
| `POST /api/passkeys/{begin,finish}` | Agrega una passkey (pide step-up) |
| `DELETE /api/passkeys/{id}` | Quita una passkey (pide step-up) |
| `POST /api/recovery-codes` | Reemplaza los códigos (pide step-up) |
| `DELETE /api/sessions/others` | Cierra las demás sesiones |
| `GET /api/account` | Passkeys, sesiones y actividad |
| `POST /api/logout` | Sale |

## Configuración

| Variable | Por defecto | |
|---|---|---|
| `PASSGATE_ORIGIN` | `http://localhost:8080` | Origen público. Fuera de `localhost` debe ser `https` |
| `PASSGATE_ADDR` | `:8080` | Dirección donde escucha |
| `PASSGATE_DB` | `passgate.db` | Archivo SQLite |
| `PASSGATE_TRUST_PROXY` | `0` | `1` para tomar la IP de `X-Forwarded-For`, solo detrás de un proxy propio |

Cambiar el dominio de `PASSGATE_ORIGIN` invalida las passkeys existentes: están atadas a él.

## Pruebas

```bash
go test ./...
```

Usan un autenticador virtual contra el servidor completo: phishing, repetición, CSRF, clones, step-up vencido y códigos usados en paralelo.

## Stack

Go · [go-webauthn](https://github.com/go-webauthn/webauthn) · SQLite sin CGO · JavaScript sin dependencias · Docker Compose

## Licencia

MIT
