# Passgate

Autenticación sin contraseñas con passkeys (WebAuthn/FIDO2), escrita en Go.

## Cómo funciona

- El autenticador del usuario genera un par de llaves; el servidor guarda solo la pública.
- El login es una firma sobre un challenge, verificada con esa llave pública.
- La verificación biométrica o el PIN ocurren en el dispositivo; el servidor solo recibe la bandera `UV`.
- Cada credencial queda ligada al `rpId`, así que no funciona en otro dominio.

## Seguridad

- Challenges de un solo uso, guardados en el servidor, con expiración de 2 min.
- Credenciales descubribles, para no exponer qué usuarios existen.
- Agregar una passkey requiere step-up con una passkey existente.
- Los códigos de recuperación se guardan con hash, solo permiten registrar una passkey nueva y revocan las demás sesiones.
- Sesiones en el servidor con cookies `HttpOnly`, `Secure` y `SameSite=Strict`.
- Rate limiting en los endpoints de recuperación y `begin`.

## Stack

Go · go-webauthn · SQLite · Docker Compose

## Ejecutar

```bash
docker compose up
```

`http://localhost:8080`. WebAuthn acepta `localhost` sin HTTPS.

## Licencia

MIT
